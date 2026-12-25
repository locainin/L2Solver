//! Streaming object-export monitoring, diagnostic tail draining, and launch lifecycle

use super::super::{
    budget::{ObjectExportUsage, StableObject},
    object_tree::{intersect_object_scans, observe_object_tree_mode},
};
use super::POLL_SLEEP;
#[cfg(target_os = "linux")]
use super::bootstrap::{OutputControl, bootstrap_output, poll_output_control};
#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
use super::group::stop_group_before_final_scan;
#[cfg(not(all(target_os = "linux", not(target_env = "uclibc"))))]
use super::group::stop_process_group;
use super::group::{
    abort_with_workers, abort_workers_then, observe_exit, spawn_with_output, stop_after_error,
};
#[cfg(not(target_os = "linux"))]
use super::types::unsupported_scope;
use super::types::{
    DiagnosticState, ObjectExportResourceLimit, ObjectExportTimeout, ProcessError, ProcessGate,
    ResourceLimit, ScopeSession, SharedDiagnostics, StreamOutput, StreamingPolicy, ThreadSpawner,
    WorkerSpawner, check_budget, read_other, resource_limit, start_worker,
};
#[cfg(target_os = "linux")]
use super::types::{claim_scope, containment_other};
use l2_workbench::job::Job;
use std::{
    ffi::OsString,
    io::{self, Read},
    path::Path,
    process::{Child, ExitStatus, Stdio},
    sync::{Arc, Mutex, MutexGuard},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

/// Run `TShark` with discarded stdout, a bounded stderr tail, and one deadline
///
/// The isolated process group lets timeout cleanup stop helper processes too
#[cfg(test)]
pub(in crate::workbench::tshark) fn run_streaming(
    executable: &Path,
    arguments: &[OsString],
    environment: &[(OsString, OsString)],
    policy: StreamingPolicy<'_>,
) -> Result<StreamOutput, ProcessError> {
    run_streaming_with_spawner(
        executable,
        arguments,
        environment,
        policy,
        &mut ThreadSpawner,
    )
}

pub(in crate::workbench::tshark) fn run_streaming_launch(
    launch: &mut super::super::sandbox::Launch,
    policy: StreamingPolicy<'_>,
) -> Result<StreamOutput, ProcessError> {
    #[cfg(target_os = "linux")]
    {
        if !launch.output_bootstrap || launch.output_storage.is_some() {
            return Err(containment_other("object export bootstrap unavailable"));
        }
        let gate = claim_scope(&mut launch.scope)?;
        let mut output = run_streaming_inner(
            &launch.executable,
            &launch.arguments,
            &launch.environment,
            policy,
            &mut ThreadSpawner,
            Some(gate),
            Some(&mut launch.output_storage),
        )?;
        output.scope = launch
            .scope
            .as_ref()
            .and_then(super::super::resource_scope::Gate::receipt);
        Ok(output)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (launch, policy);
        Err(unsupported_scope())
    }
}

#[cfg(test)]
pub(super) fn run_streaming_with_spawner(
    executable: &Path,
    arguments: &[OsString],
    environment: &[(OsString, OsString)],
    policy: StreamingPolicy<'_>,
    spawner: &mut impl WorkerSpawner,
) -> Result<StreamOutput, ProcessError> {
    run_streaming_inner(
        executable,
        arguments,
        environment,
        policy,
        spawner,
        None,
        #[cfg(target_os = "linux")]
        None,
    )
}

pub(super) fn map_streaming_error(
    scope: &ScopeSession<'_>,
    monitor: &StreamingMonitor,
    error: ProcessError,
) -> ProcessError {
    if matches!(error, ProcessError::Containment(_))
        && let Some(limit) = scope.receipt().as_ref().and_then(resource_limit)
    {
        return ProcessError::ObjectExportResourceLimit(monitor.resource_limit_receipt(limit));
    }
    if matches!(error, ProcessError::TimedOut) {
        ProcessError::ObjectExportTimeout(monitor.timeout_receipt())
    } else {
        error
    }
}

pub(super) fn run_streaming_inner(
    executable: &Path,
    arguments: &[OsString],
    environment: &[(OsString, OsString)],
    policy: StreamingPolicy<'_>,
    spawner: &mut impl WorkerSpawner,
    gate: Option<&mut dyn ProcessGate>,
    #[cfg(target_os = "linux")] bootstrap: Option<
        &mut Option<super::super::output_storage::OutputStorage>,
    >,
) -> Result<StreamOutput, ProcessError> {
    if policy.job.is_some_and(Job::is_cancelled) {
        return Err(ProcessError::Cancelled);
    }
    if Instant::now() >= policy.deadline {
        return Err(empty_stream_timeout(policy));
    }
    #[cfg(target_os = "linux")]
    let output_bootstrap = bootstrap.is_some();
    #[cfg(not(target_os = "linux"))]
    let output_bootstrap = false;
    let mut scope = ScopeSession::new(gate);
    let mut child = spawn_with_output(
        executable,
        arguments,
        environment,
        if output_bootstrap {
            Stdio::piped()
        } else {
            Stdio::null()
        },
        Stdio::piped(),
        scope.gate.is_some(),
    )?;
    if let Err(error) = scope.enter(&mut child, policy.deadline, policy.job, output_bootstrap) {
        let error = if matches!(error, ProcessError::TimedOut) {
            empty_stream_timeout(policy)
        } else {
            error
        };
        return Err(stop_after_error(&mut scope, &mut child, error));
    }
    let (worker, diagnostics) = start_diagnostic_worker(&mut child, policy, &mut scope, spawner)?;
    let mut monitor = StreamingMonitor::new(policy, Arc::clone(&diagnostics));
    #[cfg(target_os = "linux")]
    let (root, control) = if let Some(storage) = bootstrap {
        match bootstrap_output(&mut child, storage, &scope, policy.deadline, policy.job) {
            Ok((root, control)) => (Some(root), Some(control)),
            Err(error) => {
                return Err(abort_workers_then(
                    &mut scope,
                    &mut child,
                    [worker],
                    error,
                    |scope, error| map_streaming_error(scope, &monitor, error),
                ));
            }
        }
    } else {
        (None, None)
    };
    #[cfg(target_os = "linux")]
    let policy = StreamingPolicy {
        object_root: root.as_deref().unwrap_or(policy.object_root),
        ..policy
    };
    wait_for_streaming(
        &mut child,
        worker,
        &mut monitor,
        policy,
        &mut scope,
        #[cfg(target_os = "linux")]
        control,
    )
}

fn start_diagnostic_worker(
    child: &mut Child,
    policy: StreamingPolicy<'_>,
    scope: &mut ScopeSession<'_>,
    spawner: &mut impl WorkerSpawner,
) -> Result<(JoinHandle<()>, SharedDiagnostics), ProcessError> {
    let Some(stderr) = child.stderr.take() else {
        return Err(stop_after_error(
            scope,
            child,
            read_other("stderr pipe unavailable"),
        ));
    };
    let diagnostics = Arc::new(Mutex::new(DiagnosticState::default()));
    let worker_diagnostics = Arc::clone(&diagnostics);
    let worker = start_worker(spawner, "stderr", move || {
        let result = drain_tail(stderr, policy.stderr_maximum, &worker_diagnostics);
        let mut state = lock_diagnostics(&worker_diagnostics);
        state.complete = true;
        if let Err(error) = result {
            state.error = Some(error.to_string());
        }
    })
    .map_err(|error| stop_after_error(scope, child, error))?;
    Ok((worker, diagnostics))
}

pub(super) fn wait_for_streaming(
    child: &mut Child,
    worker: JoinHandle<()>,
    monitor: &mut StreamingMonitor,
    policy: StreamingPolicy<'_>,
    scope: &mut ScopeSession<'_>,
    #[cfg(target_os = "linux")] mut control: Option<OutputControl<std::process::ChildStdout>>,
) -> Result<StreamOutput, ProcessError> {
    loop {
        if policy.job.is_some_and(Job::is_cancelled) {
            return Err(abort_with_workers(
                scope,
                child,
                [worker],
                ProcessError::Cancelled,
            ));
        }
        #[cfg(target_os = "linux")]
        let result = poll_output_control(control.as_mut(), child, policy, scope, monitor)
            .and_then(|()| monitor.poll_scoped(child, policy, scope));
        #[cfg(not(target_os = "linux"))]
        let result = monitor.poll_scoped(child, policy, scope);
        match result {
            Ok(Some(output)) => {
                let _ = worker.join();
                #[cfg(not(all(target_os = "linux", not(target_env = "uclibc"))))]
                if !output.status.success() {
                    // A failed direct child can leave helpers alive after closing stderr
                    stop_process_group(child).map_err(ProcessError::Read)?;
                }
                #[cfg(target_os = "linux")]
                let output = {
                    let waited = child.wait().map_err(ProcessError::Read)?;
                    StreamOutput {
                        status: if control.is_some() {
                            output.status
                        } else {
                            waited
                        },
                        ..output
                    }
                };
                if let Err(error) = check_budget(policy.deadline, policy.job) {
                    return Err(if matches!(error, ProcessError::TimedOut) {
                        ProcessError::ObjectExportTimeout(monitor.timeout_receipt())
                    } else {
                        error
                    });
                }
                return Ok(output);
            }
            Ok(None) => thread::sleep(POLL_SLEEP),
            Err(error) => {
                return Err(abort_workers_then(
                    scope,
                    child,
                    [worker],
                    error,
                    |scope, error| map_streaming_error(scope, monitor, error),
                ));
            }
        }
    }
}

fn empty_stream_timeout(policy: StreamingPolicy<'_>) -> ProcessError {
    ProcessError::ObjectExportTimeout(ObjectExportTimeout {
        stderr: Vec::new(),
        stderr_truncated: false,
        stderr_complete: true,
        status: None,
        usage: ObjectExportUsage {
            protocol_directory_count: policy.protocol_directory_count,
            ..ObjectExportUsage::default()
        },
        stable_objects: Vec::new(),
    })
}

pub(super) struct StreamingMonitor {
    diagnostics: Option<(Vec<u8>, bool)>,
    diagnostic_state: SharedDiagnostics,
    pub(super) status: Option<ExitStatus>,
    pub(super) usage: ObjectExportUsage,
    next_scan: Instant,
    previous_objects: Vec<StableObject>,
    pub(super) stable_objects: Vec<StableObject>,
    pub(super) unsafe_entries: bool,
}

impl StreamingMonitor {
    pub(super) fn new(policy: StreamingPolicy<'_>, diagnostic_state: SharedDiagnostics) -> Self {
        Self {
            diagnostics: None,
            diagnostic_state,
            status: None,
            usage: ObjectExportUsage {
                protocol_directory_count: policy.protocol_directory_count,
                ..ObjectExportUsage::default()
            },
            next_scan: Instant::now(),
            previous_objects: Vec::new(),
            stable_objects: Vec::new(),
            unsafe_entries: false,
        }
    }

    #[cfg(test)]
    pub(super) fn poll(
        &mut self,
        child: &mut Child,
        policy: StreamingPolicy<'_>,
    ) -> Result<Option<StreamOutput>, ProcessError> {
        self.poll_scoped(child, policy, &mut ScopeSession::new(None))
    }

    #[cfg_attr(
        all(target_os = "linux", not(target_env = "uclibc")),
        expect(
            clippy::needless_pass_by_ref_mut,
            reason = "Other targets use Child::try_wait to observe the child"
        )
    )]
    fn poll_scoped(
        &mut self,
        child: &mut Child,
        policy: StreamingPolicy<'_>,
        scope: &mut ScopeSession<'_>,
    ) -> Result<Option<StreamOutput>, ProcessError> {
        self.receive_diagnostics()?;
        if self.status.is_none() {
            self.status = observe_exit(child).map_err(ProcessError::Read)?;
        }
        if Instant::now() >= policy.deadline {
            return Err(ProcessError::TimedOut);
        }
        if self.status.is_some() && self.diagnostics.is_some() {
            scope.stop_before_reap()?;
            // Stop writers before the last scan while the leader still reserves the group ID
            #[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
            stop_group_before_final_scan(child, policy)?;
            #[cfg(all(test, target_os = "linux", not(target_env = "uclibc")))]
            super::tests::before_final_scan();
            self.scan_objects_mode(policy, true)?;
            check_budget(policy.deadline, policy.job)?;
            return self.finish().map(Some);
        }
        if Instant::now() >= self.next_scan {
            self.scan_objects_mode(policy, false)?;
            self.next_scan = Instant::now() + Duration::from_millis(50);
            check_budget(policy.deadline, policy.job)?;
        }
        Ok(None)
    }

    fn receive_diagnostics(&mut self) -> Result<(), ProcessError> {
        if self.diagnostics.is_some() {
            return Ok(());
        }
        let state = lock_diagnostics(&self.diagnostic_state);
        if let Some(error) = &state.error {
            return Err(ProcessError::Read(io::Error::other(error.clone())));
        }
        let diagnostics = state
            .complete
            .then(|| (diagnostic_bytes(&state), state.truncated));
        drop(state);
        self.diagnostics = diagnostics;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn scan_objects(&mut self, policy: StreamingPolicy<'_>) -> Result<(), ProcessError> {
        self.scan_objects_mode(policy, true)
    }

    pub(super) fn scan_objects_mode(
        &mut self,
        policy: StreamingPolicy<'_>,
        final_scan: bool,
    ) -> Result<(), ProcessError> {
        match observe_object_tree_mode(policy, &mut self.usage, final_scan) {
            Ok(current) => {
                if !current.transient_change {
                    // Every non-directory must be a private regular file in a protocol directory
                    self.unsafe_entries = usize::try_from(current.files).ok()
                        != Some(current.stable_objects.len())
                        || current.entries - current.files != policy.protocol_directory_count;
                    self.stable_objects =
                        intersect_object_scans(&self.previous_objects, &current.stable_objects);
                    self.previous_objects = current.stable_objects;
                }
                Ok(())
            }
            Err(ProcessError::ObjectExportLimit(mut limit)) => {
                // Only objects unchanged across complete scans qualify for a partial snapshot
                limit.stable_objects.clone_from(&self.stable_objects);
                Err(ProcessError::ObjectExportLimit(limit))
            }
            Err(error) => Err(error),
        }
    }

    fn finish(&mut self) -> Result<StreamOutput, ProcessError> {
        let status = self
            .status
            .take()
            .ok_or_else(|| read_other("TShark exit status unavailable"))?;
        let (stderr, stderr_truncated) = self
            .diagnostics
            .take()
            .ok_or_else(|| read_other("TShark diagnostic output unavailable"))?;
        Ok(StreamOutput {
            stderr,
            stderr_truncated,
            status,
            object_usage: self.usage,
            objects: if status.success() {
                std::mem::take(&mut self.previous_objects)
            } else {
                std::mem::take(&mut self.stable_objects)
            },
            unsafe_entries: self.unsafe_entries,
            scope: None,
        })
    }

    fn timeout_receipt(&self) -> ObjectExportTimeout {
        let state = lock_diagnostics(&self.diagnostic_state);
        ObjectExportTimeout {
            stderr: diagnostic_bytes(&state),
            stderr_truncated: state.truncated,
            stderr_complete: state.complete && state.error.is_none(),
            status: self.status,
            usage: self.usage,
            stable_objects: self.stable_objects.clone(),
        }
    }

    fn resource_limit_receipt(&self, limit: ResourceLimit) -> ObjectExportResourceLimit {
        let state = lock_diagnostics(&self.diagnostic_state);
        ObjectExportResourceLimit {
            limit,
            stderr: diagnostic_bytes(&state),
            stderr_truncated: state.truncated,
            stderr_complete: state.complete && state.error.is_none(),
            usage: self.usage,
            stable_objects: self.stable_objects.clone(),
        }
    }
}

fn diagnostic_bytes(state: &DiagnosticState) -> Vec<u8> {
    state.stderr.iter().copied().collect()
}

fn drain_tail(
    mut reader: impl Read,
    maximum: usize,
    diagnostics: &SharedDiagnostics,
) -> io::Result<()> {
    let mut buffer = [0_u8; 8192];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            return Ok(());
        }
        append_diagnostic_tail(diagnostics, &buffer, count, maximum)?;
    }
}

fn append_diagnostic_tail(
    diagnostics: &SharedDiagnostics,
    buffer: &[u8],
    count: usize,
    maximum: usize,
) -> io::Result<()> {
    let mut state = lock_diagnostics(diagnostics);
    let combined = state.stderr.len().saturating_add(count);
    if combined > maximum {
        state.truncated = true;
    }
    let excess = combined.saturating_sub(maximum);
    let start = if excess >= state.stderr.len() {
        let skip = excess - state.stderr.len();
        state.stderr.clear();
        skip
    } else {
        drop(state.stderr.drain(..excess));
        0
    };
    let slice = buffer
        .get(start..count)
        .ok_or_else(|| io::Error::other("diagnostic buffer range is invalid"))?;
    state.stderr.extend(slice.iter().copied());
    drop(state);
    Ok(())
}

fn lock_diagnostics(diagnostics: &SharedDiagnostics) -> MutexGuard<'_, DiagnosticState> {
    diagnostics
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
