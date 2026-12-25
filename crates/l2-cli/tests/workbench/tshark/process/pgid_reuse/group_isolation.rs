use super::*;

#[test]
fn streaming_cleanup_never_signals_a_reused_process_group() -> Result<(), Box<dyn Error>> {
    check_process_group(
        Mode::Streaming,
        "streaming_cleanup_never_signals_a_reused_process_group",
    )
}

#[test]
fn buffered_cleanup_never_signals_a_reused_process_group() -> Result<(), Box<dyn Error>> {
    check_process_group(
        Mode::Buffered,
        "buffered_cleanup_never_signals_a_reused_process_group",
    )
}

fn check_process_group(mode: Mode, test: &str) -> Result<(), Box<dyn Error>> {
    if !in_private_namespace(module_path!(), test)? {
        return Ok(());
    }
    let (temporary, object_root) = temp_objects()?;
    let leader_path = temporary.path().join("leader.pid");
    let ready = temporary.path().join("detached.ready");
    let release = temporary.path().join("release");
    let _release = ReleaseOnDrop(release.clone());
    let script = "printf '%s\n' \"$$\" > \"$LEADER_FILE\"; setsid sh -c ': > \"$READY\"; while [ ! -f \"$RELEASE\" ]; do sleep 0.02; done' & while [ ! -f \"$READY\" ]; do sleep 0.01; done; exit 7";
    let env = [
        env_path("LEADER_FILE", &leader_path),
        env_path("READY", &ready),
        env_path("RELEASE", &release),
    ];
    let worker =
        thread::spawn(move || run_mode(mode, script, &env, Duration::from_secs(2), &object_root));
    wait_until(|| ready.exists(), Duration::from_secs(2))?;
    let leader = read_pid(&leader_path)?;
    let flags = WaitPidFlag::WEXITED | WaitPidFlag::WNOHANG | WaitPidFlag::WNOWAIT;
    wait_until(
        || {
            matches!(
                waitid(Id::Pid(Pid::from_raw(leader)), flags),
                Ok(WaitStatus::Exited(_, _)) | Err(Errno::ECHILD)
            )
        },
        Duration::from_secs(2),
    )?;
    // Give the real monitor a chance to observe the already-exited leader
    thread::sleep(Duration::from_millis(100));
    fs::write("/proc/sys/kernel/ns_last_pid", (leader - 1).to_string())?;
    let mut victim = Victim(
        Command::new("sleep")
            .arg("30")
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    let victim_pid = victim.0.id();
    let result = worker
        .join()
        .map_err(|_| io::Error::other("capture worker panicked"))?;
    let victim_was_running = victim.0.try_wait()?.is_none();
    fs::write(&release, b"release")?;
    match (mode, result) {
        (Mode::Buffered, Err(ProcessError::TimedOut)) => {}
        (Mode::Streaming, Err(ProcessError::ObjectExportTimeout(timeout))) => {
            assert_eq!(timeout.status.as_ref().and_then(ExitStatus::code), Some(7));
        }
        _ => return Err("capture did not preserve the timeout result".into()),
    }
    assert!(
        victim_was_running,
        "cleanup signalled the unrelated process group {victim_pid} after leader {leader} exited"
    );
    assert_ne!(
        victim_pid,
        u32::try_from(leader)?,
        "the exited leader's identity was reallocated before cleanup"
    );
    Ok(())
}

#[test]
fn cleanup_after_an_external_reap_does_not_signal_a_reused_group() -> Result<(), Box<dyn Error>> {
    if !in_private_namespace(
        module_path!(),
        "cleanup_after_an_external_reap_does_not_signal_a_reused_group",
    )? {
        return Ok(());
    }
    let temporary = tempfile::tempdir()?;
    let victim_path = temporary.path().join("victim.pid");
    let release = temporary.path().join("release");
    let _release = ReleaseOnDrop(release.clone());
    let script = "read -r trigger || exit 10; setsid sh -c 'printf \"%s\\n\" \"$$\" > \"$VICTIM\"; while [ ! -f \"$RELEASE\" ]; do sleep 0.02; done' & wait";
    let mut owner = Victim(
        Command::new("sh")
            .args(["-c", script])
            .env("VICTIM", &victim_path)
            .env("RELEASE", &release)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    let mut leader = Command::new("sh")
        .args(["-c", "exit 7"])
        .process_group(0)
        .spawn()?;
    let leader_pid = Pid::from_raw(i32::try_from(leader.id())?);
    waitpid(leader_pid, None)?;

    fs::write(
        "/proc/sys/kernel/ns_last_pid",
        (leader_pid.as_raw() - 1).to_string(),
    )?;
    owner
        .0
        .stdin
        .as_mut()
        .ok_or("fixture input unavailable")?
        .write_all(b"go\n")?;
    let victim_pid = read_pid(&victim_path)?;
    assert_eq!(victim_pid, leader_pid.as_raw(), "failed to force PID reuse");
    let flags = WaitPidFlag::WEXITED | WaitPidFlag::WNOHANG | WaitPidFlag::WNOWAIT;
    assert_eq!(waitid(Id::Pid(leader_pid), flags), Err(Errno::ECHILD));

    stop_and_reap(&mut leader);
    thread::sleep(Duration::from_millis(25));
    let victim_was_running = process_is_running(u32::try_from(victim_pid)?)?;
    fs::write(&release, b"release")?;
    let _ = owner.0.wait()?;
    assert!(
        victim_was_running,
        "cleanup signalled the unrelated group after ECHILD"
    );
    Ok(())
}

fn check_external_reap(mode: Mode, fail_reader: bool) -> Result<(), Box<dyn Error>> {
    let (temporary, object_root) = temp_objects()?;
    let pid_path = temporary.path().join("child.pid");
    let mut spawner = HookSpawner {
        pid_path: pid_path.clone(),
        reap: true,
        reaped: false,
        fail: fail_reader,
    };
    super::super::OBSERVED_POLLS.set(Some(0));
    let start = Instant::now();
    let result = run_mode_with_spawner(
        mode,
        "printf '%s\n' \"$$\" > \"$PID_FILE\"; exit 7",
        &[env_path("PID_FILE", &pid_path)],
        Duration::from_secs(2),
        &object_root,
        &mut spawner,
    );
    let polls = super::super::OBSERVED_POLLS.replace(None);
    if fail_reader {
        assert!(
            matches!(result, Err(ProcessError::WorkerSpawn { source, .. }) if source.kind() == io::ErrorKind::WouldBlock),
            "reader-start error lost precedence"
        );
    } else {
        assert!(
            matches!(result, Err(ProcessError::Read(source)) if source.raw_os_error() == Some(Errno::ECHILD as i32)),
            "lost child status did not return ECHILD"
        );
    }
    assert_eq!(
        polls,
        Some(1),
        "cleanup performed another wait after ECHILD"
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "lost child cleanup exceeded its bound"
    );
    Ok(())
}

#[test]
fn capture_reports_a_lost_child_without_waiting_again() -> Result<(), Box<dyn Error>> {
    check_external_reap(Mode::Buffered, false)?;
    check_external_reap(Mode::Streaming, false)
}

#[test]
fn reader_start_failure_keeps_precedence_after_an_external_reap() -> Result<(), Box<dyn Error>> {
    check_external_reap(Mode::Buffered, true)?;
    check_external_reap(Mode::Streaming, true)
}

#[test]
fn streaming_signal_exit_preserves_the_termination_status() -> Result<(), Box<dyn Error>> {
    use std::os::unix::process::ExitStatusExt;

    let (_temporary, object_root) = temp_objects()?;
    let status = run_mode(
        Mode::Streaming,
        "kill -TERM $$",
        &[],
        Duration::from_secs(2),
        &object_root,
    )?;
    assert_eq!(status.signal(), Some(nix::libc::SIGTERM));
    Ok(())
}
