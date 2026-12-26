use super::*;

#[test]
fn keeps_bounded_diagnostic_tail() -> Result<(), Box<dyn Error>> {
    let (_temporary, object_root) = temp_objects()?;
    let output = run_sh_streaming(
        "printf '%0100000d' 0; printf '%0100000d' 0 >&2; printf ' final-error' >&2",
        &[],
        policy(
            Instant::now() + Duration::from_secs(2),
            &object_root,
            0,
            ObjectExportBudget::default(),
        ),
    )?;

    assert!(output.status.success());
    assert_eq!(output.stderr.len(), 64);
    assert!(output.stderr_truncated);
    assert!(output.stderr.ends_with(b"final-error"));
    Ok(())
}

#[test]
fn streaming_failure_keeps_tshark_diagnostic() -> Result<(), Box<dyn Error>> {
    let (_temporary, object_root) = temp_objects()?;
    let output = run_sh_streaming(
        "printf 'export denied' >&2; exit 7",
        &[],
        policy(
            Instant::now() + Duration::from_secs(2),
            &object_root,
            0,
            ObjectExportBudget::default(),
        ),
    )?;

    assert_eq!(output.status.code(), Some(7));
    assert_eq!(output.stderr, b"export denied");
    assert!(!output.stderr_truncated);
    Ok(())
}

#[test]
fn streaming_deadline_stops_process_group() -> Result<(), Box<dyn Error>> {
    let (temporary, object_root) = temp_objects()?;
    let pid_path = temporary.path().join("descendant.pid");
    let script = "(/bin/sh -c 'printf %s \"$$\" > \"$PID_FILE\"; while :; do :; done') & exit 0";
    let error = run_sh_streaming(
        script,
        &[env_path("PID_FILE", &pid_path)],
        policy(
            Instant::now() + Duration::from_millis(250),
            &object_root,
            0,
            ObjectExportBudget::default(),
        ),
    )
    .err()
    .ok_or("a descendant keeping stderr open must time out")?;

    assert!(matches!(error, ProcessError::ObjectExportTimeout(_)));
    #[cfg(target_os = "linux")]
    assert_pid_stopped(&pid_path)?;
    Ok(())
}

#[test]
fn streaming_cancellation_stops_process_before_deadline() -> Result<(), Box<dyn Error>> {
    let job = Job::new("test TShark cancellation");
    let cancellation_job = job.clone();
    let cancellation = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(75));
        cancellation_job.request_cancel();
    });
    let (_temporary, object_root) = temp_objects()?;
    let mut streaming_policy = policy(
        Instant::now() + Duration::from_secs(5),
        &object_root,
        0,
        ObjectExportBudget::default(),
    );
    streaming_policy.job = Some(&job);
    let started = Instant::now();

    let error = run_sh_streaming("exec sleep 30", &[], streaming_policy)
        .err()
        .ok_or("cancelled TShark work should stop with a cancellation error")?;
    cancellation
        .join()
        .map_err(|_| "cancellation worker panicked")?;

    assert!(matches!(error, ProcessError::Cancelled));
    assert!(started.elapsed() < Duration::from_secs(2));
    Ok(())
}

#[cfg(target_os = "linux")]
struct DetachedPidGuard {
    pid_path: PathBuf,
}

#[cfg(target_os = "linux")]
impl DetachedPidGuard {
    fn kill_pid(&self, timeout: Duration) -> Result<(), Box<dyn Error>> {
        use nix::{
            sys::signal::{Signal, kill},
            unistd::Pid,
        };

        let deadline = Instant::now() + timeout;
        let pid = loop {
            if let Ok(text) = fs::read_to_string(&self.pid_path)
                && let Ok(pid) = text.trim().parse::<i32>()
            {
                break pid;
            }
            if Instant::now() >= deadline {
                return Err("detached child did not publish its PID file".into());
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        match kill(Pid::from_raw(pid), Signal::SIGKILL) {
            Ok(()) | Err(nix::errno::Errno::ESRCH) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for DetachedPidGuard {
    fn drop(&mut self) {
        let _ = self.kill_pid(Duration::from_millis(500));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn streaming_timeout_cleanup_is_bounded_for_detached_stderr_holder() -> Result<(), Box<dyn Error>> {
    use std::sync::mpsc;

    let (temporary, object_root) = temp_objects()?;
    let pid_path = temporary.path().join("detached.pid");
    let detached = DetachedPidGuard {
        pid_path: pid_path.clone(),
    };
    // Publish the detached PID atomically and wait for it before exiting so cleanup never races
    let script = concat!(
        "setsid /bin/sh -c 'printf %s \"$$\" > \"$PID_FILE.tmp\" && ",
        "mv \"$PID_FILE.tmp\" \"$PID_FILE\" && exec sleep 30' & ",
        "while [ ! -s \"$PID_FILE\" ]; do sleep 0.005; done; exit 0",
    );
    let environment = [env_path("PID_FILE", &pid_path)];
    let deadline = Instant::now() + Duration::from_millis(150);
    let started = Instant::now();
    let (sender, receiver) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let result = run_sh_streaming(
            script,
            &environment,
            policy(deadline, &object_root, 0, ObjectExportBudget::default()),
        );
        let _ = sender.send(result);
    });
    let early_result = receiver.recv_timeout(Duration::from_secs(2));
    let returned_within_bound = early_result.is_ok();
    if !returned_within_bound {
        detached.kill_pid(Duration::from_secs(1))?;
    }
    let result = match early_result {
        Ok(result) => result,
        Err(_) => receiver
            .recv_timeout(Duration::from_secs(2))
            .map_err(|_| "streaming test worker did not stop after detached child cleanup")?,
    };
    if returned_within_bound {
        detached.kill_pid(Duration::from_secs(1))?;
    }
    worker
        .join()
        .map_err(|_| "streaming test worker panicked")?;

    assert!(
        returned_within_bound,
        "streaming timeout cleanup waited for detached stderr EOF"
    );
    assert!(matches!(result, Err(ProcessError::ObjectExportTimeout(_))));
    assert!(started.elapsed() < Duration::from_secs(2));
    Ok(())
}

#[test]
fn streaming_completes_before_deadline() -> Result<(), Box<dyn Error>> {
    let (_temporary, object_root, protocol_root) = temp_protocol_objects("http")?;
    let object_path = protocol_root.join("payload.bin");
    let output = run_sh_streaming(
        "printf x > \"$OBJECT_FILE\"; printf 'export complete' >&2",
        &[env_path("OBJECT_FILE", &object_path)],
        policy(
            Instant::now() + Duration::from_secs(2),
            &object_root,
            1,
            ObjectExportBudget {
                temporary_bytes: 1,
                temporary_files: 1,
            },
        ),
    )?;

    assert!(output.status.success());
    assert_eq!(output.stderr, b"export complete");
    assert!(!output.stderr_truncated);
    assert_eq!(output.object_usage.temporary_bytes_peak, 1);
    assert_eq!(output.object_usage.temporary_files_peak, 1);
    assert_eq!(output.object_usage.temporary_tree_entries_peak, 2);
    assert_eq!(output.object_usage.protocol_directory_count, 1);
    assert!(output.object_usage.temporary_scan_complete);
    Ok(())
}

#[test]
fn nonzero_exit_preserves_diagnostic_and_observed_object_usage() -> Result<(), Box<dyn Error>> {
    let (_temporary, object_root, protocol_root) = temp_protocol_objects("http")?;
    let script = "printf stable > \"$STABLE_FILE\"; printf late > \"$LATE_FILE\"; printf 'nonzero diagnostic' >&2; exit 7";
    let output = run_sh_streaming(
        script,
        &[
            env_path("STABLE_FILE", &protocol_root.join("stable.bin")),
            env_path("LATE_FILE", &protocol_root.join("late.bin")),
        ],
        policy(
            Instant::now() + Duration::from_secs(2),
            &object_root,
            1,
            ObjectExportBudget {
                temporary_bytes: 64,
                temporary_files: 2,
            },
        ),
    )?;

    assert_eq!(output.status.code(), Some(7));
    assert_eq!(output.stderr, b"nonzero diagnostic");
    assert_eq!(output.object_usage.temporary_bytes_peak, 10);
    assert_eq!(output.object_usage.temporary_files_peak, 2);
    assert!(output.object_usage.temporary_scan_complete);
    Ok(())
}
