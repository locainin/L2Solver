use super::*;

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
