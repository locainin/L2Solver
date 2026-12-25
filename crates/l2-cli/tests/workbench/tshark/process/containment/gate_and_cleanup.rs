use super::*;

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
    super::super::NEXT_SCANNED_ENTRY.with(|hook| {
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
