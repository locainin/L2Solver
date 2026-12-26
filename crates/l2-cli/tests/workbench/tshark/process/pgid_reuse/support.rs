use super::*;

pub(super) const CHILD_MARKER: &str = "L2_TSHARK_PGID_NAMESPACE_TEST";
pub(super) const IGNORED_SIGCHLD_MARKER: &str = "L2_TSHARK_IGNORED_SIGCHLD_TEST";
pub(super) const DESCENDANT_BG_SCRIPT: &str = "sh -c 'printf \"%s\\n\" \"$$\" > \"$DESCENDANT\"; i=0; while [ ! -f \"$RELEASE\" ] && [ \"$i\" -lt 100 ]; do i=$((i + 1)); sleep 0.02; done' </dev/null >/dev/null 2>&1 & while [ ! -s \"$DESCENDANT\" ]; do sleep 0.01; done;";

#[derive(Clone, Copy)]
pub(super) enum Mode {
    Buffered,
    Streaming,
}

pub(super) struct ReleaseOnDrop(pub(super) PathBuf);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        let _ = fs::write(&self.0, b"release");
    }
}

pub(super) struct Victim(pub(super) Child);

impl Drop for Victim {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

pub(super) struct PersistentPollError;

impl Drop for PersistentPollError {
    fn drop(&mut self) {
        super::super::PERSISTENT_POLL_ERROR.set(None);
    }
}

pub(super) struct HookSpawner {
    pub(super) pid_path: PathBuf,
    pub(super) reap: bool,
    pub(super) reaped: bool,
    pub(super) fail: bool,
}

impl WorkerSpawner for HookSpawner {
    fn spawn<F>(&mut self, name: &'static str, worker: F) -> io::Result<thread::JoinHandle<()>>
    where
        F: FnOnce() + Send + 'static,
    {
        if !self.reaped {
            let pid = read_pid(&self.pid_path)?;
            if self.reap {
                waitpid(Pid::from_raw(pid), None).map_err(io::Error::other)?;
            }
            self.reaped = true;
        }
        if self.fail {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "injected reader start failure",
            ));
        }
        thread::Builder::new().name(name.into()).spawn(worker)
    }
}

pub(super) fn exact_test_name(module_path: &str, test: &str) -> Result<String, Box<dyn Error>> {
    let module = module_path.split_once("::").ok_or("test module missing")?.1;
    Ok(format!("{module}::{test}"))
}

pub(super) fn read_pid(path: &Path) -> io::Result<i32> {
    let mut pid = None;
    wait_until(
        || {
            pid = fs::read_to_string(path)
                .ok()
                .and_then(|value| value.strip_suffix('\n')?.parse().ok());
            pid.is_some()
        },
        Duration::from_secs(2),
    )?;
    pid.ok_or_else(|| io::Error::other("fixture PID is unavailable"))
}

pub(super) fn wait_for_exit(pid: u32, timeout: Duration) -> io::Result<bool> {
    let deadline = Instant::now() + timeout;
    while process_is_running(pid)? && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(2));
    }
    process_is_running(pid)
}

pub(super) fn run_mode_with_spawner(
    mode: Mode,
    script: &str,
    environment: &[(OsString, OsString)],
    timeout: Duration,
    object_root: &Path,
    spawner: &mut impl WorkerSpawner,
) -> Result<ExitStatus, ProcessError> {
    let args = sh_args(script);
    match mode {
        Mode::Buffered => run_with_job_and_spawner(
            Path::new("sh"),
            &args,
            environment,
            capture_policy(timeout, None),
            spawner,
        )
        .map(|output| output.status),
        Mode::Streaming => run_streaming_with_spawner(
            Path::new("sh"),
            &args,
            environment,
            policy(
                Instant::now() + timeout,
                object_root,
                0,
                ObjectExportBudget::default(),
            ),
            spawner,
        )
        .map(|output| output.status),
    }
}

pub(super) fn run_mode(
    mode: Mode,
    script: &str,
    environment: &[(OsString, OsString)],
    timeout: Duration,
    object_root: &Path,
) -> Result<ExitStatus, ProcessError> {
    run_mode_with_spawner(
        mode,
        script,
        environment,
        timeout,
        object_root,
        &mut ThreadSpawner,
    )
}

pub(super) fn in_private_namespace(module_path: &str, test: &str) -> Result<bool, Box<dyn Error>> {
    if std::env::var_os(CHILD_MARKER).is_none() {
        let name = exact_test_name(module_path, test)?;
        let output = Command::new("unshare")
            .args([
                "--user",
                "--map-root-user",
                "--pid",
                "--fork",
                "--mount-proc",
            ])
            .arg(std::env::current_exe()?)
            .args(["--exact", &name, "--nocapture"])
            .env(CHILD_MARKER, "1")
            .output()?;
        if !output.status.success()
            && String::from_utf8_lossy(&output.stderr).contains("Operation not permitted")
        {
            eprintln!("private PID namespaces are unavailable; skipping reuse fixture");
            return Ok(false);
        }
        assert!(
            output.status.success(),
            "private namespace fixture failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return Ok(false);
    }

    // The PID allocator is changed only inside a new PID and mount namespace
    assert_eq!(
        std::process::id(),
        1,
        "fixture must be the private namespace init"
    );
    Ok(true)
}
