use super::super::{
    DiagnosticState, OutputControl, ProcessError, ProcessGate, ResourceLimit, ScopeSession,
    StreamingMonitor, ThreadSpawner, WorkerSpawner, read_bootstrap_line, resource_limit,
    run_streaming_inner, run_with_gate_and_spawner, spawn_with_output, wait_for_streaming,
};
use super::{ObjectExportBudget, capture_policy, env_path, policy, sh_args, temp_objects};
use l2_workbench::{
    job::{CgroupMemoryEvents, Job},
    tshark::{ScopeReceipt, ScopeUsage},
};
use std::{
    error::Error,
    ffi::OsString,
    fs, io,
    path::Path,
    process::Stdio,
    sync::{Arc, Mutex},
    thread::JoinHandle,
    time::{Duration, Instant},
};

struct FailingSpawner;

impl WorkerSpawner for FailingSpawner {
    fn spawn<F>(&mut self, _name: &'static str, _worker: F) -> io::Result<JoinHandle<()>>
    where
        F: FnOnce() + Send + 'static,
    {
        Err(io::Error::new(io::ErrorKind::WouldBlock, "worker failed"))
    }
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
enum VerifyMode {
    #[default]
    Accept,
    Reject,
    Pending,
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
enum GateFault {
    #[default]
    None,
    Stop,
    StopOnce,
    Member,
    PendingFreeze,
    OtherMember,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum FreezeState {
    #[default]
    Idle,
    Requested,
    Frozen,
    Verified,
}

#[derive(Default)]
struct TestGate {
    verify_mode: VerifyMode,
    verifications: usize,
    child: Option<u32>,
    stops: usize,
    fault: GateFault,
    stop_delay: Duration,
    cancel_on_stop: Option<Job>,
    waitable_on_stop: Option<bool>,
    freeze: FreezeState,
    cancel_on_freeze: Option<Job>,
}

impl ProcessGate for TestGate {
    fn verify(&mut self, child: u32) -> io::Result<bool> {
        self.verifications += 1;
        match self.verify_mode {
            VerifyMode::Accept => {
                self.child = Some(child);
                Ok(true)
            }
            VerifyMode::Pending => Ok(false),
            VerifyMode::Reject => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "wrong scope",
            )),
        }
    }

    fn stop(&mut self, _deadline: Instant) -> io::Result<()> {
        if self.verify_mode == VerifyMode::Pending {
            return Err(io::Error::other("unverified scope was stopped"));
        }
        self.stops += 1;
        if self.verify_mode == VerifyMode::Reject {
            return Ok(());
        }
        if let Some(job) = &self.cancel_on_stop {
            job.request_cancel();
        }
        std::thread::sleep(self.stop_delay);
        self.waitable_on_stop = self
            .child
            .map(|child| Path::new(&format!("/proc/{child}")).exists());
        if self.fault == GateFault::Stop || (self.fault == GateFault::StopOnce && self.stops == 1) {
            Err(io::Error::other("scope kill failed"))
        } else {
            Ok(())
        }
    }

    fn verify_member(&self, _process: &fs::File) -> io::Result<()> {
        match self.verify_mode {
            VerifyMode::Pending => Err(io::Error::other("unverified scope was queried")),
            VerifyMode::Accept if self.fault == GateFault::Member => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "wrong member",
            )),
            VerifyMode::Reject | VerifyMode::Accept => Ok(()),
        }
    }

    fn request_freeze(&mut self) -> io::Result<()> {
        if self.verify_mode != VerifyMode::Accept {
            return Err(io::Error::other("unverified freeze"));
        }
        self.freeze = FreezeState::Requested;
        Ok(())
    }

    fn poll_frozen(&mut self) -> io::Result<bool> {
        if self.verify_mode != VerifyMode::Accept {
            return Err(io::Error::other("unverified freeze"));
        }
        if let Some(job) = &self.cancel_on_freeze {
            job.request_cancel();
        }
        let frozen = self.freeze != FreezeState::Idle && self.fault != GateFault::PendingFreeze;
        if frozen {
            self.freeze = FreezeState::Frozen;
        }
        Ok(frozen)
    }

    fn verify_only_members(&mut self, outer_pid: u32) -> io::Result<()> {
        if self.verify_mode != VerifyMode::Accept {
            return Err(io::Error::other("unverified freeze"));
        }
        if self.freeze != FreezeState::Frozen
            || self.child != Some(outer_pid)
            || self.fault == GateFault::OtherMember
        {
            return Err(io::Error::other("unexpected scope member"));
        }
        self.freeze = FreezeState::Verified;
        Ok(())
    }
}

fn run_gated(
    script: &str,
    environment: &[(OsString, OsString)],
    timeout: Duration,
    job: Option<&Job>,
    spawner: &mut impl WorkerSpawner,
    gate: &mut TestGate,
) -> Result<super::super::Output, ProcessError> {
    run_with_gate_and_spawner(
        Path::new("/bin/sh"),
        &sh_args(script),
        environment,
        capture_policy(timeout, job),
        spawner,
        gate,
    )
}

fn run_streaming_gated(
    script: &str,
    environment: &[(OsString, OsString)],
    root: &Path,
    gate: &mut TestGate,
    storage: Option<&mut Option<crate::workbench::tshark::output_storage::OutputStorage>>,
) -> Result<super::super::StreamOutput, ProcessError> {
    run_streaming_inner(
        Path::new("/bin/sh"),
        &sh_args(script),
        environment,
        policy(
            Instant::now() + Duration::from_secs(2),
            root,
            0,
            ObjectExportBudget::default(),
        ),
        &mut ThreadSpawner,
        Some(gate),
        storage,
    )
}

fn assert_proc_gone(pid: u32) {
    assert!(!Path::new(&format!("/proc/{pid}")).exists());
}

#[test]
fn scope_gate_rejection() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let marker = directory.path().join("released");
    let mut gate = TestGate {
        verify_mode: VerifyMode::Reject,
        ..TestGate::default()
    };
    let result = run_gated(
        "IFS= read -r token || exit 0; : > \"$MARKER\"",
        &[env_path("MARKER", &marker)],
        Duration::from_secs(2),
        None,
        &mut ThreadSpawner,
        &mut gate,
    );
    assert!(matches!(result, Err(ProcessError::Containment(_))));
    assert_eq!(gate.verifications, 1);
    assert_eq!(gate.stops, 0);
    assert!(!marker.exists());
    Ok(())
}

#[test]
fn scope_verification_deadline() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let marker = directory.path().join("released");
    let mut gate = TestGate {
        verify_mode: VerifyMode::Pending,
        ..TestGate::default()
    };
    let started = Instant::now();
    let result = run_gated(
        "IFS= read -r token && : > \"$MARKER\"",
        &[env_path("MARKER", &marker)],
        Duration::from_millis(50),
        None,
        &mut ThreadSpawner,
        &mut gate,
    );
    assert!(matches!(result, Err(ProcessError::TimedOut)));
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(!marker.exists());
    Ok(())
}

#[test]
fn scope_cleanup_order() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let marker = directory.path().join("released");
    let mut gate = TestGate::default();
    let output = run_gated(
        "IFS= read -r token && printf %s \"$token\" > \"$MARKER\"",
        &[env_path("MARKER", &marker)],
        Duration::from_secs(2),
        None,
        &mut ThreadSpawner,
        &mut gate,
    )?;
    assert!(output.status.success());
    assert_eq!(fs::read_to_string(marker)?, "scope");
    assert_eq!(gate.stops, 1);
    assert_eq!(gate.waitable_on_stop, Some(true));
    Ok(())
}

#[test]
fn scope_cleanup_deadline() {
    let mut gate = TestGate {
        stop_delay: Duration::from_millis(350),
        ..TestGate::default()
    };
    let result = run_gated(
        "IFS= read -r token",
        &[],
        Duration::from_millis(200),
        None,
        &mut ThreadSpawner,
        &mut gate,
    );
    assert_eq!(gate.stops, 1);
    assert!(matches!(result, Err(ProcessError::TimedOut)));
}

#[test]
fn scope_cleanup_cancellation() {
    let job = Job::new("scope cleanup cancellation");
    let mut gate = TestGate {
        cancel_on_stop: Some(job.clone()),
        ..TestGate::default()
    };
    let result = run_gated(
        "IFS= read -r token",
        &[],
        Duration::from_secs(2),
        Some(&job),
        &mut ThreadSpawner,
        &mut gate,
    );
    assert_eq!(gate.stops, 1);
    assert!(matches!(result, Err(ProcessError::Cancelled)));
}

#[test]
fn object_scan_cancellation() -> Result<(), Box<dyn Error>> {
    let (_directory, root) = temp_objects()?;
    fs::write(root.join("first"), b"one")?;
    fs::write(root.join("second"), b"two")?;
    let job = Job::new("object scan cancellation");
    let cancellation = job.clone();
    super::NEXT_SCANNED_ENTRY.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || cancellation.request_cancel()));
    });
    let mut scan_policy = policy(
        Instant::now() + Duration::from_secs(2),
        &root,
        0,
        ObjectExportBudget::default(),
    );
    scan_policy.job = Some(&job);
    let mut monitor = StreamingMonitor::new(
        scan_policy,
        Arc::new(Mutex::new(DiagnosticState::default())),
    );
    assert!(matches!(
        monitor.scan_objects(scan_policy),
        Err(ProcessError::Cancelled)
    ));
    assert!(!monitor.usage.temporary_scan_complete);
    Ok(())
}

#[test]
fn cleanup_error_timeout() -> Result<(), Box<dyn Error>> {
    let mut gate = TestGate {
        fault: GateFault::Stop,
        ..TestGate::default()
    };
    let result = run_gated(
        "IFS= read -r token && exec sleep 30",
        &[],
        Duration::from_millis(150),
        None,
        &mut ThreadSpawner,
        &mut gate,
    );
    assert!(matches!(
        result,
        Err(ProcessError::ScopeCleanup { primary: Some(primary), source })
            if matches!(*primary, ProcessError::TimedOut) && source.to_string() == "scope kill failed"
    ));
    assert_eq!(gate.stops, 1);
    assert_eq!(gate.waitable_on_stop, Some(true));
    assert_proc_gone(gate.child.ok_or("missing child")?);
    Ok(())
}

#[test]
fn worker_start_cleanup() -> Result<(), Box<dyn Error>> {
    let mut gate = TestGate::default();
    let result = run_gated(
        "IFS= read -r token && exec sleep 30",
        &[],
        Duration::from_secs(2),
        None,
        &mut FailingSpawner,
        &mut gate,
    );
    assert!(matches!(result, Err(ProcessError::WorkerSpawn { .. })));
    assert_eq!(gate.stops, 1);
    assert_eq!(gate.waitable_on_stop, Some(true));
    assert_proc_gone(gate.child.ok_or("missing child")?);
    Ok(())
}

#[test]
fn streaming_cleanup_retry() -> Result<(), Box<dyn Error>> {
    let (_temporary, root) = temp_objects()?;
    for (fault, retry_fails) in [(GateFault::StopOnce, false), (GateFault::Stop, true)] {
        let mut gate = TestGate {
            fault,
            ..TestGate::default()
        };
        let result = run_streaming_gated("IFS= read -r token", &[], &root, &mut gate, None);
        assert_eq!(gate.stops, 2, "streaming cleanup must retry a failed stop");
        let Err(ProcessError::ScopeCleanup { primary, source }) = result else {
            return Err("failed cleanup did not produce a cleanup error".into());
        };
        assert_eq!(source.to_string(), "scope kill failed");
        if retry_fails {
            assert!(matches!(
                primary.as_deref(),
                Some(ProcessError::ScopeCleanup { primary: None, source })
                    if source.to_string() == "scope kill failed"
            ));
        } else {
            assert!(primary.is_none(), "successful retry must add no error");
        }
        assert_proc_gone(gate.child.ok_or("missing child")?);
    }
    Ok(())
}

#[test]
fn storage_gate_rejection() -> Result<(), Box<dyn Error>> {
    let (directory, root) = temp_objects()?;
    let marker = directory.path().join("released");
    let mut gate = TestGate::default();
    let mut storage = None;
    let result = run_streaming_gated(
        "IFS= read -r token || exit; printf '{\"child-pid\":4294967295,\"mnt-namespace\":1}\\nL2_EXPORT_READY\\n'; IFS= read -r token && : > \"$MARKER\"",
        &[env_path("MARKER", &marker)],
        &root,
        &mut gate,
        Some(&mut storage),
    );
    assert!(matches!(result, Err(ProcessError::Containment(_))));
    assert!(storage.is_none());
    assert_eq!(gate.stops, 1);
    assert_eq!(gate.waitable_on_stop, Some(true));
    assert!(!marker.exists());
    Ok(())
}

#[test]
fn scope_member_rejection() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::MetadataExt;

    let (directory, root) = temp_objects()?;
    let marker = directory.path().join("released");
    let env = [
        env_path("MARKER", &marker),
        (
            OsString::from("BOOT_PID"),
            std::process::id().to_string().into(),
        ),
        (
            OsString::from("BOOT_NS"),
            fs::metadata("/proc/self/ns/mnt")?.ino().to_string().into(),
        ),
    ];
    let mut gate = TestGate {
        fault: GateFault::Member,
        ..TestGate::default()
    };
    let mut storage = None;
    let result = run_streaming_gated(
        "IFS= read -r token || exit; printf '{\"child-pid\":%s,\"mnt-namespace\":%s}\\nL2_EXPORT_READY\\n' \"$BOOT_PID\" \"$BOOT_NS\"; IFS= read -r token && : > \"$MARKER\"",
        &env,
        &root,
        &mut gate,
        Some(&mut storage),
    );
    assert!(
        matches!(result, Err(ProcessError::Containment(error)) if error.to_string() == "wrong member")
    );
    assert!(storage.is_none());
    assert_eq!(gate.stops, 1);
    assert!(!marker.exists());
    Ok(())
}

#[test]
fn bootstrap_line_bounds() {
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut oversized = io::Cursor::new(vec![b'x'; 4096]);
    assert!(matches!(
        read_bootstrap_line(&mut oversized, deadline, None),
        Err(ProcessError::Containment(error)) if error.kind() == io::ErrorKind::InvalidData
    ));
    let mut incomplete = io::Cursor::new(b"ready".to_vec());
    assert!(matches!(
        read_bootstrap_line(&mut incomplete, deadline, None),
        Err(ProcessError::Containment(error)) if error.kind() == io::ErrorKind::UnexpectedEof
    ));
}

#[test]
fn completion_status() -> Result<(), Box<dyn Error>> {
    let mut control = OutputControl::new(io::Cursor::new(
        b"{\"exit-code\":7}\nL2_EXPORT_DONE:7\n".as_slice(),
    ));
    assert_eq!(
        control.poll(Instant::now() + Duration::from_secs(1), None)?,
        Some(7)
    );
    Ok(())
}

#[test]
fn completion_status_mismatch() {
    let mut control = OutputControl::new(io::Cursor::new(
        b"{\"exit-code\":7}\nL2_EXPORT_DONE:0\n".as_slice(),
    ));
    assert!(matches!(
        control.poll(Instant::now() + Duration::from_secs(1), None),
        Err(ProcessError::Containment(_))
    ));
}

#[test]
fn completion_invalid_frames() {
    let oversized = vec![b'x'; 4097];
    let deadline = Instant::now() + Duration::from_secs(1);
    for bytes in [
        b"L2_EXPORT_DONE:256\n".as_slice(),
        b"L2_EXPORT_DONE:00\n".as_slice(),
        b"{\"exit-code\":7}\n{\"exit-code\":7}\n".as_slice(),
        b"L2_EXPORT_DONE:".as_slice(),
        oversized.as_slice(),
    ] {
        let mut control = OutputControl::new(io::Cursor::new(bytes));
        assert!(matches!(
            control.poll(deadline, None),
            Err(ProcessError::Containment(_))
        ));
    }
}

#[test]
fn completion_cleanup_status() -> Result<(), Box<dyn Error>> {
    for (status, reject_only) in [(0_u8, false), (7, false), (255, false), (0, true)] {
        let (_temporary, root) = temp_objects()?;
        let script = format!(
            "printf '{{\"exit-code\":{status}}}\\nL2_EXPORT_DONE:{status}\\n'; exec 1>&- 2>&-; IFS= read -r"
        );
        let mut child = spawn_with_output(
            Path::new("/bin/sh"),
            &sh_args(&script),
            &[],
            Stdio::piped(),
            Stdio::null(),
            true,
        )?;
        let stdout = child.stdout.take().ok_or("control pipe missing")?;
        let flags = rustix::fs::fcntl_getfl(&stdout)?;
        rustix::fs::fcntl_setfl(&stdout, flags | rustix::fs::OFlags::NONBLOCK)?;
        let scan_policy = policy(
            Instant::now() + Duration::from_secs(2),
            &root,
            0,
            ObjectExportBudget::default(),
        );
        let diagnostics = Arc::new(Mutex::new(DiagnosticState {
            complete: true,
            ..DiagnosticState::default()
        }));
        let mut monitor = StreamingMonitor::new(scan_policy, diagnostics);
        let worker = std::thread::spawn(|| {});
        let mut gate = TestGate {
            child: Some(child.id()),
            fault: if reject_only {
                GateFault::OtherMember
            } else {
                GateFault::None
            },
            ..TestGate::default()
        };
        let result = {
            let mut scope = ScopeSession::new(Some(&mut gate));
            scope.verified = true;
            wait_for_streaming(
                &mut child,
                worker,
                &mut monitor,
                scan_policy,
                &mut scope,
                Some(OutputControl::new(stdout)),
            )
        };
        if reject_only {
            assert!(matches!(result, Err(ProcessError::Containment(_))));
        } else {
            assert_eq!(result?.status.code(), Some(i32::from(status)));
        }
        assert_eq!(
            gate.freeze,
            if reject_only {
                FreezeState::Frozen
            } else {
                FreezeState::Verified
            }
        );
        assert_eq!(gate.stops, 1);
        assert_proc_gone(child.id());
    }
    Ok(())
}

#[test]
fn scope_freeze_budget() {
    let job = Job::new("freeze cancellation");
    let mut gate = TestGate {
        fault: GateFault::PendingFreeze,
        cancel_on_freeze: Some(job.clone()),
        ..TestGate::default()
    };
    let mut scope = ScopeSession::new(Some(&mut gate));
    scope.verified = true;
    assert!(matches!(
        scope.finish_output(1, Instant::now() + Duration::from_secs(2), Some(&job)),
        Err(ProcessError::Cancelled)
    ));

    let mut gate = TestGate {
        fault: GateFault::PendingFreeze,
        ..TestGate::default()
    };
    let mut scope = ScopeSession::new(Some(&mut gate));
    scope.verified = true;
    assert!(matches!(
        scope.finish_output(1, Instant::now() + Duration::from_millis(25), None),
        Err(ProcessError::TimedOut)
    ));
}

const fn scope_receipt(usage: Option<ScopeUsage>) -> ScopeReceipt {
    ScopeReceipt {
        memory_max_bytes: 4096,
        memory_high_bytes: 2048,
        swap_max_bytes: 0,
        tasks_max: 4,
        effective_memory_max_bytes: 4096,
        effective_memory_high_bytes: 2048,
        effective_swap_max_bytes: 0,
        effective_tasks_max: 4,
        usage,
    }
}

const fn scope_usage(
    memory_events: Option<CgroupMemoryEvents>,
    tasks_max_events: Option<u64>,
    observed_after_stop: bool,
) -> ScopeUsage {
    ScopeUsage {
        memory_peak_bytes: None,
        tasks_peak: None,
        memory_events,
        tasks_max_events,
        observed_after_stop,
        observed_while_frozen: false,
    }
}

#[test]
fn scope_pressure_events() {
    assert!(resource_limit(&scope_receipt(None)).is_none());
    let usage = scope_usage(
        Some(CgroupMemoryEvents {
            high: 1,
            max: 1,
            ..CgroupMemoryEvents::default()
        }),
        None,
        false,
    );
    assert!(resource_limit(&scope_receipt(Some(usage))).is_none());
}

#[test]
fn scope_limit_events() {
    let cases = [
        (
            scope_usage(
                Some(CgroupMemoryEvents {
                    oom: 1,
                    ..CgroupMemoryEvents::default()
                }),
                Some(0),
                true,
            ),
            Some(ResourceLimit::Memory),
        ),
        (
            scope_usage(
                Some(CgroupMemoryEvents {
                    oom_kill: 1,
                    ..CgroupMemoryEvents::default()
                }),
                Some(0),
                true,
            ),
            Some(ResourceLimit::Memory),
        ),
        (scope_usage(None, Some(1), true), Some(ResourceLimit::Tasks)),
    ];
    for (usage, expected) in cases {
        assert_eq!(resource_limit(&scope_receipt(Some(usage))), expected);
    }
}
