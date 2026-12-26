use super::*;

pub(super) fn sh_args(script: &str) -> [OsString; 2] {
    [OsString::from("-c"), OsString::from(script)]
}

pub(super) fn env_path(key: &str, path: &Path) -> (OsString, OsString) {
    (OsString::from(key), path.as_os_str().to_owned())
}

pub(super) fn empty_object_root(directory: &Path) -> Result<(), Box<dyn Error>> {
    std::fs::create_dir(directory)?;
    Ok(())
}

pub(super) fn temp_objects() -> Result<(tempfile::TempDir, PathBuf), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let object_root = temporary.path().join("objects");
    empty_object_root(&object_root)?;
    Ok((temporary, object_root))
}

pub(super) fn temp_protocol_objects(
    protocol: &str,
) -> Result<(tempfile::TempDir, PathBuf, PathBuf), Box<dyn Error>> {
    let (temporary, object_root) = temp_objects()?;
    let protocol_root = object_root.join(protocol);
    empty_object_root(&protocol_root)?;
    Ok((temporary, object_root, protocol_root))
}

pub(super) const fn policy(
    deadline: Instant,
    object_root: &Path,
    protocol_directory_count: u64,
    object_budget: ObjectExportBudget,
) -> StreamingPolicy<'_> {
    StreamingPolicy {
        stderr_maximum: 64,
        deadline,
        object_root,
        protocol_directory_count,
        object_budget,
        job: None,
    }
}

#[cfg(target_os = "linux")]
pub(super) const fn capture_policy(
    timeout: Duration,
    job: Option<&Job>,
) -> super::super::CapturePolicy<'_> {
    super::super::CapturePolicy {
        timeout,
        stdout_maximum: 1024,
        stderr_maximum: 1024,
        job,
    }
}

pub(super) fn run_sh_streaming(
    script: &str,
    environment: &[(OsString, OsString)],
    streaming_policy: StreamingPolicy<'_>,
) -> Result<StreamOutput, ProcessError> {
    run_streaming(
        Path::new("/bin/sh"),
        &sh_args(script),
        environment,
        streaming_policy,
    )
}

#[cfg(target_os = "linux")]
pub(super) fn wait_until(
    mut condition: impl FnMut() -> bool,
    timeout: Duration,
) -> std::io::Result<()> {
    let deadline = Instant::now() + timeout;
    while !condition() {
        if Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "fixture did not become ready",
            ));
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn process_is_running(pid: u32) -> std::io::Result<bool> {
    let status = match fs::read_to_string(format!("/proc/{pid}/status")) {
        Ok(status) => status,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    let state = status
        .lines()
        .find_map(|line| {
            line.strip_prefix("State:")
                .and_then(|rest| rest.split_whitespace().next())
        })
        .ok_or_else(|| std::io::Error::other("process state is unavailable"))?;
    Ok(state != "Z" && state != "X")
}

#[cfg(target_os = "linux")]
pub(super) fn assert_pid_stopped(pid_path: &Path) -> Result<(), Box<dyn Error>> {
    let pid = fs::read_to_string(pid_path)?.parse::<u32>()?;
    assert!(!process_is_running(pid)?);
    Ok(())
}
