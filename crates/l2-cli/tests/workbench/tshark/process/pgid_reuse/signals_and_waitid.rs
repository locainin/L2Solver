use super::*;

#[test]
fn ignored_sigchld_rejects_capture_before_launching_tshark() -> Result<(), Box<dyn Error>> {
    const TEST: &str = "ignored_sigchld_rejects_capture_before_launching_tshark";
    if std::env::var_os(IGNORED_SIGCHLD_MARKER).is_some() {
        return check_ignored_sigchld();
    }
    if !in_private_namespace(module_path!(), TEST)? {
        return Ok(());
    }
    let name = exact_test_name(module_path!(), TEST)?;
    // Set SIGCHLD directly because shells may change it before exec
    let output = Command::new("python3")
        .args([
            "-c",
            "import os, signal, sys; signal.signal(signal.SIGCHLD, signal.SIG_IGN); os.execv(sys.argv[1], [sys.argv[1], '--exact', sys.argv[2], '--nocapture'])",
        ])
        .arg(std::env::current_exe()?)
        .arg(name)
        .env(IGNORED_SIGCHLD_MARKER, "1")
        .output()?;
    assert!(
        output.status.success(),
        "ignored SIGCHLD fixture failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

fn check_ignored_sigchld() -> Result<(), Box<dyn Error>> {
    let status = fs::read_to_string("/proc/self/status")?;
    let mask = status
        .lines()
        .find_map(|line| line.strip_prefix("SigIgn:"))
        .ok_or("missing SigIgn")?;
    let mask = u128::from_str_radix(mask.trim(), 16)?;
    assert_ne!(
        mask & (1_u128 << (nix::libc::SIGCHLD - 1)),
        0,
        "fixture did not inherit ignored SIGCHLD"
    );
    for mode in [Mode::Buffered, Mode::Streaming] {
        let (temporary, object_root) = temp_objects()?;
        let started = temporary.path().join("tshark-started");
        let result = run_mode(
            mode,
            "printf started > \"$STARTED\"",
            &[env_path("STARTED", &started)],
            Duration::from_secs(1),
            &object_root,
        );
        assert!(
            !started.exists(),
            "capture launched despite ignored SIGCHLD"
        );
        assert!(
            matches!(result, Err(ProcessError::Spawn(error)) if error.kind() == io::ErrorKind::Unsupported && error.to_string().contains("SIGCHLD")),
            "ignored SIGCHLD did not return a clear spawn error"
        );
    }
    Ok(())
}

#[test]
fn sigchld_policy_requires_a_valid_nonignored_mask() -> Result<(), Box<dyn Error>> {
    let sigchld = 1_u128 << (nix::libc::SIGCHLD - 1);
    let high_signal = 1_u128 << 100;
    check_sigchld_policy("SigIgn:\t0000000000000000\n")?;
    check_sigchld_policy(&format!("SigIgn:\t{high_signal:032x}\n"))?;
    for ignored in [
        format!("SigIgn:\t{sigchld:016x}\n"),
        format!("SigIgn:\t{:032x}\n", high_signal | sigchld),
    ] {
        assert_eq!(
            check_sigchld_policy(&ignored)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::Unsupported)
        );
    }
    for invalid in [
        "",
        "SigIgn:\n",
        "SigIgn: not-hex\n",
        "SigIgn: 100000000000000000000000000000000\n",
    ] {
        assert_eq!(
            check_sigchld_policy(invalid)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::InvalidData)
        );
    }
    Ok(())
}

#[test]
fn interrupted_waitid_does_not_fail_capture() -> Result<(), Box<dyn Error>> {
    for mode in [Mode::Buffered, Mode::Streaming] {
        let (_temporary, object_root) = temp_objects()?;
        super::super::NEXT_POLL_ERROR.set(Some(Errno::EINTR));
        let result = run_mode(mode, "exit 0", &[], Duration::from_secs(2), &object_root);
        assert_eq!(
            super::super::NEXT_POLL_ERROR.take(),
            None,
            "waitid fault was not consumed"
        );
        assert!(
            result?.success(),
            "capture failed after a transient waitid interruption"
        );
    }
    Ok(())
}

#[test]
fn interrupted_cleanup_still_terminates_and_reaps_the_owned_child() -> Result<(), Box<dyn Error>> {
    let mut child = Command::new("sh")
        .args(["-c", "exec sleep 30"])
        .process_group(0)
        .spawn()?;
    super::super::NEXT_POLL_ERROR.set(Some(Errno::EINTR));
    stop_and_reap(&mut child);
    let exited = child.try_wait()?.is_some();
    if !exited {
        child.kill()?;
        child.wait()?;
    }
    assert_eq!(
        super::super::NEXT_POLL_ERROR.take(),
        None,
        "waitid fault was not consumed"
    );
    assert!(
        exited,
        "an interrupted cleanup left the owned child running"
    );
    Ok(())
}

#[test]
fn buffered_failure_stops_descendant_after_it_closes_capture_pipes() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let pid_path = temporary.path().join("descendant.pid");
    let release = temporary.path().join("release");
    let _release = ReleaseOnDrop(release.clone());
    let script = format!("{DESCENDANT_BG_SCRIPT} exit 7");
    let output = run(
        Path::new("sh"),
        &sh_args(&script),
        &[
            env_path("DESCENDANT", &pid_path),
            env_path("RELEASE", &release),
        ],
        Duration::from_secs(2),
        1024,
        1024,
    )?;
    let descendant = u32::try_from(read_pid(&pid_path)?)?;
    let still_running = wait_for_exit(descendant, Duration::from_millis(300))?;
    fs::write(&release, b"release")?;
    let _ = wait_for_exit(descendant, Duration::from_secs(1))?;
    assert_eq!(output.status.code(), Some(7));
    assert!(
        !still_running,
        "failed buffered capture left a same-group descendant running"
    );
    Ok(())
}

fn exited_leader_stops_descendant(mode: Mode, exit_code: i32) -> Result<(), Box<dyn Error>> {
    let (temporary, object_root) = temp_objects()?;
    let pid_path = temporary.path().join("descendant.pid");
    let release = temporary.path().join("release");
    let _release = ReleaseOnDrop(release.clone());
    let script = format!(
        "{DESCENDANT_BG_SCRIPT} printf captured; printf diagnostic >&2; exit \"$EXIT_CODE\""
    );
    let arguments = sh_args(&script);
    let environment = [
        env_path("DESCENDANT", &pid_path),
        env_path("RELEASE", &release),
        (OsString::from("EXIT_CODE"), exit_code.to_string().into()),
    ];
    match mode {
        Mode::Buffered => {
            let output = run(
                Path::new("sh"),
                &arguments,
                &environment,
                Duration::from_secs(2),
                1024,
                1024,
            )?;
            assert_eq!(output.status.code(), Some(exit_code));
            assert_eq!(output.stdout, b"captured");
            assert_eq!(output.stderr, b"diagnostic");
        }
        Mode::Streaming => {
            let scan_state = Rc::new(std::cell::RefCell::new(None));
            let observer_state = Rc::clone(&scan_state);
            let observer_pid_path = pid_path.clone();
            super::super::FINAL_SCAN_OBSERVER.replace(Some(Box::new(move || {
                let observed = read_pid(&observer_pid_path)
                    .and_then(|pid| u32::try_from(pid).map_err(io::Error::other))
                    .and_then(process_is_running);
                observer_state.replace(Some(observed));
            })));
            let output = run_streaming(
                Path::new("sh"),
                &arguments,
                &environment,
                policy(
                    Instant::now() + Duration::from_secs(2),
                    &object_root,
                    0,
                    ObjectExportBudget::default(),
                ),
            )?;
            assert_eq!(output.status.code(), Some(exit_code));
            assert_eq!(output.stderr, b"diagnostic");
            assert!(output.object_usage.temporary_scan_complete);
            let running_at_scan = scan_state
                .take()
                .ok_or("the final object scan was not observed")??;
            assert!(
                !running_at_scan,
                "the final object scan started while a descendant could still write"
            );
        }
    }
    let descendant = u32::try_from(read_pid(&pid_path)?)?;
    assert!(
        !wait_for_exit(descendant, Duration::from_millis(300))?,
        "capture left a same-group descendant running"
    );
    Ok(())
}

#[test]
fn buffered_success_descendant_cleanup() -> Result<(), Box<dyn Error>> {
    exited_leader_stops_descendant(Mode::Buffered, 0)
}

#[test]
fn streaming_success_descendant_cleanup() -> Result<(), Box<dyn Error>> {
    exited_leader_stops_descendant(Mode::Streaming, 0)
}

#[test]
fn streaming_failure_final_scan_quiescence() -> Result<(), Box<dyn Error>> {
    exited_leader_stops_descendant(Mode::Streaming, 7)
}

#[test]
fn persistent_waitid_error_does_not_abandon_a_live_owned_child() -> Result<(), Box<dyn Error>> {
    let mut child = Victim(Command::new("sleep").arg("30").process_group(0).spawn()?);
    super::super::OBSERVED_POLLS.set(Some(0));
    super::super::PERSISTENT_POLL_ERROR.set(Some(Errno::EPERM));
    let _fault = PersistentPollError;
    stop_and_reap(&mut child.0);
    let status = child.0.try_wait()?;
    assert_eq!(
        super::super::OBSERVED_POLLS.replace(None),
        Some(1),
        "the waitid fault was not observed during cleanup"
    );
    assert!(
        status.is_some(),
        "persistent waitid failure abandoned the owned child"
    );
    Ok(())
}

fn check_persistent_waitid_failure(mode: Mode) -> Result<(), Box<dyn Error>> {
    let (temporary, object_root) = temp_objects()?;
    let pid_path = temporary.path().join("child.pid");
    let release = temporary.path().join("release");
    let _release = ReleaseOnDrop(release.clone());
    let mut spawner = HookSpawner {
        pid_path: pid_path.clone(),
        reap: false,
        reaped: false,
        fail: false,
    };
    super::super::OBSERVED_POLLS.set(Some(0));
    super::super::PERSISTENT_POLL_ERROR.set(Some(Errno::EPERM));
    let _fault = PersistentPollError;
    let result = run_mode_with_spawner(
        mode,
        "printf '%s\\n' \"$$\" > \"$PID_FILE\"; i=0; while [ ! -f \"$RELEASE\" ] && [ \"$i\" -lt 100 ]; do i=$((i + 1)); sleep 0.02; done",
        &[
            env_path("PID_FILE", &pid_path),
            env_path("RELEASE", &release),
        ],
        Duration::from_secs(2),
        &object_root,
        &mut spawner,
    );
    let polls = super::super::OBSERVED_POLLS.replace(None);
    let pid = Pid::from_raw(read_pid(&pid_path)?);
    let outcome = waitpid(pid, Some(WaitPidFlag::WNOHANG));
    if matches!(outcome, Ok(WaitStatus::StillAlive)) {
        fs::write(&release, b"release")?;
        wait_until(
            || {
                !matches!(
                    waitpid(pid, Some(WaitPidFlag::WNOHANG)),
                    Ok(WaitStatus::StillAlive)
                )
            },
            Duration::from_secs(2),
        )?;
    }
    assert!(
        matches!(result, Err(ProcessError::Read(error)) if error.raw_os_error() == Some(Errno::EPERM as i32)),
        "the original waitid error was not reported"
    );
    assert_eq!(
        polls,
        Some(2),
        "monitor and cleanup must both encounter the persistent failure"
    );
    assert_eq!(
        outcome,
        Err(Errno::ECHILD),
        "the runner left the owned child unreaped"
    );
    Ok(())
}

#[test]
fn persistent_waitid_error_keeps_the_runner_error_and_reaps_the_child() -> Result<(), Box<dyn Error>>
{
    if !in_private_namespace(
        module_path!(),
        "persistent_waitid_error_keeps_the_runner_error_and_reaps_the_child",
    )? {
        return Ok(());
    }
    check_persistent_waitid_failure(Mode::Buffered)?;
    check_persistent_waitid_failure(Mode::Streaming)
}
