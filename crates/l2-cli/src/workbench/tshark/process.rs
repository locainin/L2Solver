//! Managed offline `TShark` subprocess execution with pipe budgets and resource scopes

#[cfg(target_os = "linux")]
mod bootstrap;
mod group;
mod streaming;
mod types;

pub(super) use group::capture;
#[cfg(test)]
pub(super) use streaming::run_streaming;
pub(super) use streaming::run_streaming_launch;
#[cfg(test)]
pub(super) use types::{ObjectExportResourceLimit, ObjectExportTimeout};
pub(super) use types::{
    Output, ProcessError, ResourceLimit, StreamOutput, StreamingPolicy, check_budget, read_other,
    resource_limit,
};

#[cfg(test)]
use super::{
    budget::{ObjectExportBudget, ObjectExportResource, ObjectExportUsage},
    object_tree::{
        ObjectTreeScan, observe_object_tree, observe_object_tree_mode, observe_tree_entry,
        open_tree_directory,
    },
};
#[cfg(all(test, target_os = "linux"))]
use bootstrap::{OutputControl, read_bootstrap_line};
#[cfg(all(test, target_os = "linux"))]
use group::check_sigchld_policy;
#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
use group::stop_process_group;
use group::{
    abort_with_workers, join_workers_after_stop, observe_exit, spawn_with_output, stop_after_error,
    stop_and_reap,
};
#[cfg(all(test, target_os = "linux", not(target_env = "uclibc")))]
use group::{
    group_stop_result, process_group_has_live_members, validate_proc_mount, validate_proc_view,
    wait_for_group_stop,
};
use l2_workbench::job::Job;
#[cfg(all(test, target_os = "linux", not(target_env = "uclibc")))]
use nix::sys::wait::{Id, waitid};
#[cfg(all(test, target_os = "linux"))]
use std::{
    error::Error,
    fs::{self, File},
    io,
    sync::Arc,
};
use std::{
    ffi::OsString,
    path::Path,
    process::{Child, ExitStatus, Stdio},
    sync::mpsc,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
#[cfg(test)]
use streaming::{
    StreamingMonitor, map_streaming_error, run_streaming_inner, run_streaming_with_spawner,
    wait_for_streaming,
};
#[cfg(test)]
use types::DiagnosticState;
#[cfg(all(test, target_os = "linux"))]
use types::invalid_control;
#[cfg(not(target_os = "linux"))]
use types::unsupported_scope;
use types::{CapturePolicy, ProcessGate, ScopeSession, ThreadSpawner, WorkerSpawner, start_worker};
#[cfg(target_os = "linux")]
use types::{claim_scope, containment_other};

const WORKER_STOP_WAIT: Duration = Duration::from_millis(100);
const POLL_SLEEP: Duration = Duration::from_millis(3);

#[cfg(test)]
#[path = "../../../tests/workbench/tshark/process.rs"]
pub(super) mod tests;

#[cfg(all(test, target_os = "linux"))]
fn run_with_gate_and_spawner(
    executable: &Path,
    arguments: &[OsString],
    environment: &[(OsString, OsString)],
    policy: CapturePolicy<'_>,
    spawner: &mut impl WorkerSpawner,
    gate: &mut dyn ProcessGate,
) -> Result<Output, ProcessError> {
    run_capture(
        executable,
        arguments,
        environment,
        policy,
        spawner,
        Some(gate),
    )
}

/// Run an offline `TShark` process while draining both pipes and enforcing hard budgets
#[cfg(test)]
pub(super) fn run(
    executable: &Path,
    arguments: &[OsString],
    environment: &[(OsString, OsString)],
    timeout: Duration,
    stdout_maximum: usize,
    stderr_maximum: usize,
) -> Result<Output, ProcessError> {
    let policy = CapturePolicy {
        timeout,
        stdout_maximum,
        stderr_maximum,
        job: None,
    };
    run_with_job_and_spawner(
        executable,
        arguments,
        environment,
        policy,
        &mut ThreadSpawner,
    )
}

pub(super) fn run_launch(
    launch: &mut super::sandbox::Launch,
    timeout: Duration,
    stdout_maximum: usize,
    stderr_maximum: usize,
    job: Option<&Job>,
) -> Result<Output, ProcessError> {
    #[cfg(target_os = "linux")]
    {
        if launch.output_bootstrap {
            return Err(containment_other("object export requires streaming"));
        }
        let policy = CapturePolicy {
            timeout,
            stdout_maximum,
            stderr_maximum,
            job,
        };
        let gate = claim_scope(&mut launch.scope)?;
        let mut output = run_capture(
            &launch.executable,
            &launch.arguments,
            &launch.environment,
            policy,
            &mut ThreadSpawner,
            Some(gate),
        )?;
        if let Some(receipt) = launch
            .scope
            .as_ref()
            .and_then(super::resource_scope::Gate::receipt)
        {
            if let Some(limit) = resource_limit(&receipt) {
                return Err(match limit {
                    ResourceLimit::Memory => ProcessError::MemoryLimit(Box::new(receipt)),
                    ResourceLimit::Tasks => ProcessError::TaskLimit(Box::new(receipt)),
                });
            }
            output.scope = Some(receipt);
        }
        Ok(output)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (launch, timeout, stdout_maximum, stderr_maximum, job);
        Err(unsupported_scope())
    }
}

#[cfg(test)]
fn run_with_job_and_spawner(
    executable: &Path,
    arguments: &[OsString],
    environment: &[(OsString, OsString)],
    policy: CapturePolicy<'_>,
    spawner: &mut impl WorkerSpawner,
) -> Result<Output, ProcessError> {
    run_capture(executable, arguments, environment, policy, spawner, None)
}

fn run_capture(
    executable: &Path,
    arguments: &[OsString],
    environment: &[(OsString, OsString)],
    policy: CapturePolicy<'_>,
    spawner: &mut impl WorkerSpawner,
    gate: Option<&mut dyn ProcessGate>,
) -> Result<Output, ProcessError> {
    let CapturePolicy {
        timeout,
        stdout_maximum,
        stderr_maximum,
        job,
    } = policy;
    if job.is_some_and(Job::is_cancelled) {
        return Err(ProcessError::Cancelled);
    }
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or(ProcessError::TimedOut)?;
    let mut scope = ScopeSession::new(gate);
    let mut child = spawn_with_output(
        executable,
        arguments,
        environment,
        Stdio::piped(),
        Stdio::piped(),
        scope.gate.is_some(),
    )?;
    let (stdout, stderr) = (|| -> Result<_, ProcessError> {
        // Keep stdin open so the sandbox supervisor holds the scope until usage is sampled
        scope.enter(&mut child, deadline, job, scope.gate.is_some())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| read_other("stdout pipe unavailable"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| read_other("stderr pipe unavailable"))?;
        Ok((stdout, stderr))
    })()
    .map_err(|error| stop_after_error(&mut scope, &mut child, error))?;
    let (sender, receiver) = mpsc::channel();
    let stdout_sender = sender.clone();
    let stdout_worker = match start_worker(spawner, "stdout", move || {
        let _ = stdout_sender.send((true, capture(stdout, stdout_maximum)));
    }) {
        Ok(worker) => worker,
        Err(error) => {
            // No reader owns stderr yet, so close it before stopping the process
            drop(stderr);
            return Err(stop_after_error(&mut scope, &mut child, error));
        }
    };
    let stderr_worker = match start_worker(spawner, "stderr", move || {
        let _ = sender.send((false, capture(stderr, stderr_maximum)));
    }) {
        Ok(worker) => worker,
        Err(error) => {
            // Stop the process group so the first reader can finish before joining
            let error = stop_after_error(&mut scope, &mut child, error);
            join_workers_after_stop([stdout_worker]);
            return Err(error);
        }
    };
    wait_for_capture(
        &mut child,
        &receiver,
        [stdout_worker, stderr_worker],
        deadline,
        job,
        &mut scope,
    )
}

fn wait_for_capture(
    child: &mut Child,
    receiver: &mpsc::Receiver<(bool, Result<Vec<u8>, ProcessError>)>,
    workers: [JoinHandle<()>; 2],
    deadline: Instant,
    job: Option<&Job>,
    scope: &mut ScopeSession<'_>,
) -> Result<Output, ProcessError> {
    let (mut stdout_result, mut stderr_result, mut status) = (None, None, None);
    let ready = (|| -> Result<(), ProcessError> {
        loop {
            if job.is_some_and(Job::is_cancelled) {
                return Err(ProcessError::Cancelled);
            }
            while let Ok((is_stdout, result)) = receiver.try_recv() {
                let bytes = result?;
                *(if is_stdout {
                    &mut stdout_result
                } else {
                    &mut stderr_result
                }) = Some(bytes);
            }
            if status.is_none() {
                status = observe_exit(child).map_err(ProcessError::Read)?;
                if status.is_some() {
                    scope.sample_usage();
                }
            }
            if stdout_result.is_some() && stderr_result.is_some() && child.stdin.is_some() {
                // Sample live counters before releasing the supervisor to exit the scope
                scope.sample_usage();
                drop(child.stdin.take());
                if status.is_none() {
                    status = observe_exit(child).map_err(ProcessError::Read)?;
                }
            }
            if status.is_some() && stdout_result.is_some() && stderr_result.is_some() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(ProcessError::TimedOut);
            }
            thread::sleep(POLL_SLEEP);
        }
    })();
    if let Err(error) = ready {
        return Err(abort_with_workers(scope, child, workers, error));
    }
    for worker in workers {
        let _ = worker.join();
    }
    finish_capture(
        child,
        status,
        stdout_result,
        stderr_result,
        deadline,
        job,
        scope,
    )
}

fn finish_capture(
    child: &mut Child,
    status: Option<ExitStatus>,
    stdout_result: Option<Vec<u8>>,
    stderr_result: Option<Vec<u8>>,
    deadline: Instant,
    job: Option<&Job>,
    scope: &mut ScopeSession<'_>,
) -> Result<Output, ProcessError> {
    let cleanup = scope.stop();
    let budget = check_budget(deadline, job);
    if let Err(source) = cleanup {
        stop_and_reap(child);
        return Err(ProcessError::ScopeCleanup {
            primary: budget.err().map(Box::new),
            source,
        });
    }
    if let Err(error) = budget {
        stop_and_reap(child);
        return Err(error);
    }
    // The waitable leader reserves its group until all capture helpers are signalled
    #[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
    let status = {
        let _ = status;
        stop_process_group(child).map_err(ProcessError::Read)?;
        child.wait().map_err(ProcessError::Read)?
    };
    #[cfg(not(all(target_os = "linux", not(target_env = "uclibc"))))]
    let status = status.ok_or_else(|| read_other("TShark exit status unavailable"))?;
    check_budget(deadline, job)?;
    Ok(Output {
        stdout: stdout_result.unwrap_or_default(),
        stderr: stderr_result.unwrap_or_default(),
        status,
        scope: None,
    })
}

#[cfg(all(test, target_os = "linux"))]
#[path = "../../../tests/workbench/tshark/process_regressions.rs"]
mod regression_tests;
