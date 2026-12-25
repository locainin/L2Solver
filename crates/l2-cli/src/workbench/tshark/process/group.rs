//! Child spawning, bounded pipe capture, waitable exit checks, and process-group teardown

use super::types::{ProcessError, ScopeSession, with_cleanup_error};
#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
use super::types::{StreamingPolicy, check_budget};
use super::{POLL_SLEEP, WORKER_STOP_WAIT};
#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
use l2_workbench::job::Job;
#[cfg(all(not(test), target_os = "linux", not(target_env = "uclibc")))]
use nix::sys::wait::{Id, waitid};
#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
use nix::sys::wait::{WaitPidFlag, WaitStatus};
#[cfg(unix)]
use nix::{
    sys::signal::{Signal, killpg},
    unistd::Pid,
};
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
use std::time::Duration;
use std::{
    ffi::OsString,
    io::{self, Read},
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    thread::{self, JoinHandle},
    time::Instant,
};

#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
const GROUP_STOP_WAIT: Duration = Duration::from_millis(500);

pub(super) fn stop_after_error(
    scope: &mut ScopeSession<'_>,
    child: &mut Child,
    primary: ProcessError,
) -> ProcessError {
    let error = scope.failure(primary);
    stop_and_reap(child);
    error
}

pub(super) fn abort_with_workers<const WORKERS: usize>(
    scope: &mut ScopeSession<'_>,
    child: &mut Child,
    workers: [JoinHandle<()>; WORKERS],
    primary: ProcessError,
) -> ProcessError {
    abort_workers_then(scope, child, workers, primary, |_, error| error)
}

pub(super) fn abort_workers_then<const WORKERS: usize>(
    scope: &mut ScopeSession<'_>,
    child: &mut Child,
    workers: [JoinHandle<()>; WORKERS],
    primary: ProcessError,
    map_error: impl FnOnce(&ScopeSession<'_>, ProcessError) -> ProcessError,
) -> ProcessError {
    let lost = matches!(&primary, ProcessError::Read(source) if lost_child(source));
    let cleanup = scope.stop();
    if !lost {
        stop_and_reap(child);
    }
    join_workers_after_stop(workers);
    with_cleanup_error(map_error(scope, primary), cleanup)
}

pub(super) fn spawn_with_output(
    executable: &Path,
    arguments: &[OsString],
    environment: &[(OsString, OsString)],
    stdout: Stdio,
    stderr: Stdio,
    gated: bool,
) -> Result<Child, ProcessError> {
    // Auto-reaped children cannot reserve their process group during cleanup
    #[cfg(target_os = "linux")]
    ensure_waitable_children().map_err(ProcessError::Spawn)?;
    let mut command = Command::new(executable);
    // Retain only command lookup and the Windows system root from the caller environment
    let preserved = ["PATH", "SystemRoot"]
        .into_iter()
        .filter_map(|name| Some((name, std::env::var_os(name)?)))
        .collect::<Vec<_>>();
    command.env_clear();
    for (name, value) in preserved {
        command.env(name, value);
    }
    // A dedicated group lets timeout cleanup stop helper processes with the direct child
    #[cfg(unix)]
    command.process_group(0);
    // Explicit TLS-key-log input is the only source of secrets for this process
    for (name, value) in environment {
        command.env(name, value);
    }
    command
        .args(arguments)
        .stdin(if gated { Stdio::piped() } else { Stdio::null() })
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .map_err(ProcessError::Spawn)
}

#[cfg(target_os = "linux")]
fn ensure_waitable_children() -> io::Result<()> {
    let status = fs::read_to_string("/proc/self/status").map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("cannot inspect SIGCHLD policy: {error}"),
        )
    })?;
    check_sigchld_policy(&status)
}

#[cfg(target_os = "linux")]
pub(super) fn check_sigchld_policy(status: &str) -> io::Result<()> {
    let mask = status
        .lines()
        .find_map(|line| line.strip_prefix("SigIgn:"))
        .and_then(|value| u128::from_str_radix(value.trim(), 16).ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "cannot read SIGCHLD policy"))?;
    if mask & (1_u128 << (nix::libc::SIGCHLD - 1)) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TShark cannot start while SIGCHLD is ignored",
        ));
    }
    Ok(())
}

pub(in crate::workbench::tshark) fn capture(
    mut reader: impl Read,
    maximum: usize,
) -> Result<Vec<u8>, ProcessError> {
    let mut bytes = Vec::new();
    let mut scratch = [0_u8; 8192];
    loop {
        let remaining = maximum - bytes.len();
        // The extra byte is read only into stack memory after the budget is full
        let read_size = remaining.clamp(1, scratch.len());
        let (buffer, _) = scratch.split_at_mut(read_size);
        let count = match reader.read(buffer) {
            Ok(0) => {
                bytes.shrink_to_fit();
                return Ok(bytes);
            }
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(ProcessError::Read(error)),
        };
        if remaining == 0 {
            return Err(ProcessError::OutputLimit);
        }
        let chunk = buffer.get(..count).ok_or_else(|| {
            ProcessError::Read(io::Error::new(
                io::ErrorKind::InvalidData,
                "reader returned an invalid byte count",
            ))
        })?;
        let required = bytes.len() + chunk.len();
        if required > bytes.capacity() {
            // Moving reallocations can temporarily retain both buffers; this bounds retained capacity
            let target = bytes
                .capacity()
                .saturating_mul(2)
                .max(required)
                .min(maximum);
            bytes
                .try_reserve_exact(target - bytes.len())
                .map_err(|error| ProcessError::Read(io::Error::other(error)))?;
            if bytes.capacity() > maximum {
                return Err(ProcessError::OutputLimit);
            }
        }
        bytes.extend_from_slice(chunk);
    }
}

#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
pub(super) fn observe_exit(child: &Child) -> io::Result<Option<ExitStatus>> {
    use std::os::unix::process::ExitStatusExt;

    #[cfg(test)]
    super::tests::record_observe();
    let pid = Pid::from_raw(i32::try_from(child.id()).map_err(io::Error::other)?);
    let flags = WaitPidFlag::WEXITED | WaitPidFlag::WNOHANG | WaitPidFlag::WNOWAIT;
    #[cfg(test)]
    let status = super::tests::waitid_with_fault(pid, flags);
    #[cfg(not(test))]
    let status = waitid(Id::Pid(pid), flags);
    let status = match status {
        Ok(status) => status,
        // Returning to the caller keeps cancellation and deadlines observable
        Err(nix::errno::Errno::EINTR) => return Ok(None),
        Err(error) => return Err(io::Error::from_raw_os_error(error as i32)),
    };
    let raw = match status {
        WaitStatus::StillAlive => return Ok(None),
        WaitStatus::Exited(_, code) => code << 8,
        WaitStatus::Signaled(_, signal, core_dumped) => {
            signal as i32 | if core_dumped { 0x80 } else { 0 }
        }
        _ => return Err(io::Error::other("unexpected TShark child status")),
    };
    // This owner keeps the exit status waitable until group cleanup finishes
    Ok(Some(ExitStatus::from_raw(raw)))
}

#[cfg(not(all(target_os = "linux", not(target_env = "uclibc"))))]
pub(super) fn observe_exit(child: &mut Child) -> io::Result<Option<ExitStatus>> {
    child.try_wait()
}

fn lost_child(error: &io::Error) -> bool {
    #[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
    {
        error.raw_os_error() == Some(nix::libc::ECHILD)
    }
    #[cfg(not(all(target_os = "linux", not(target_env = "uclibc"))))]
    {
        let _ = error;
        false
    }
}

pub(super) fn stop_and_reap(child: &mut Child) {
    // A helper can keep stdout or stderr open after the direct child exits
    let Ok(exited) = stop_process_group(child) else {
        return;
    };
    if !exited {
        let _ = child.kill();
    }
    let _ = child.wait();
}

pub(super) fn join_workers_after_stop<T, const WORKERS: usize>(workers: [JoinHandle<T>; WORKERS]) {
    let deadline = Instant::now() + WORKER_STOP_WAIT;
    while workers.iter().any(|worker| !worker.is_finished()) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        thread::sleep(remaining.min(POLL_SLEEP));
    }
    // A detached descendant can keep an inherited pipe open after the child is gone
    for worker in workers {
        if worker.is_finished() {
            let _ = worker.join();
        }
    }
}

pub(super) fn stop_process_group(child: &Child) -> io::Result<bool> {
    // A lost child cannot safely identify a group by its old PID
    #[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
    let exited = match observe_exit(child) {
        Ok(status) => status.is_some(),
        Err(error) if lost_child(&error) => return Err(error),
        // Other observation errors do not release the owned child
        Err(_) => false,
    };
    #[cfg(not(all(target_os = "linux", not(target_env = "uclibc"))))]
    let exited = false;
    #[cfg(unix)]
    if let Ok(process_group) = i32::try_from(child.id())
        && process_group > 1
    {
        // The run created this group specifically for the child and its descendants
        let _ = killpg(Pid::from_raw(process_group), Signal::SIGKILL);
    }
    #[cfg(not(unix))]
    let _ = child;
    Ok(exited)
}

#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
pub(super) fn stop_group_before_final_scan(
    child: &Child,
    policy: StreamingPolicy<'_>,
) -> Result<(), ProcessError> {
    stop_process_group(child).map_err(ProcessError::Read)?;
    validate_proc_view().map_err(ProcessError::Read)?;
    let cleanup_deadline = Instant::now() + GROUP_STOP_WAIT;
    let deadline = policy.deadline.min(cleanup_deadline);
    group_stop_result(
        wait_for_group_stop(Path::new("/proc"), child.id(), deadline, policy.job),
        cleanup_deadline,
        policy.deadline,
    )?;
    check_budget(policy.deadline, policy.job)
}

#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
pub(super) fn group_stop_result(
    result: Result<(), ProcessError>,
    cleanup_deadline: Instant,
    operation_deadline: Instant,
) -> Result<(), ProcessError> {
    match result {
        Err(ProcessError::TimedOut) if cleanup_deadline < operation_deadline => {
            Err(ProcessError::Read(io::Error::new(
                io::ErrorKind::TimedOut,
                "TShark process group did not stop",
            )))
        }
        result => result,
    }
}

#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
pub(super) fn validate_proc_view() -> io::Result<()> {
    let self_pid = fs::read_link("/proc/self")?;
    if self_pid.to_str() != Some(std::process::id().to_string().as_str()) {
        return Err(io::Error::other("procfs uses a different PID namespace"));
    }
    validate_proc_mount(&fs::read_to_string("/proc/self/mountinfo")?)
}

#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
pub(super) fn validate_proc_mount(mountinfo: &str) -> io::Result<()> {
    let mut found = false;
    for line in mountinfo.lines() {
        let (mount, filesystem) = line
            .split_once(" - ")
            .ok_or_else(|| io::Error::other("invalid procfs mount information"))?;
        found |= proc_mount_exposes_processes(mount, filesystem)?;
    }
    if !found {
        return Err(io::Error::other("procfs mount is unavailable"));
    }
    Ok(())
}

#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
fn proc_mount_exposes_processes(mount: &str, filesystem: &str) -> io::Result<bool> {
    let mut mount_fields = mount.split_whitespace();
    if mount_fields.nth(4) != Some("/proc") {
        return Ok(false);
    }
    let mount_options = mount_fields
        .next()
        .ok_or_else(|| io::Error::other("procfs mount options are unavailable"))?;
    let mut filesystem_fields = filesystem.split_whitespace();
    if filesystem_fields.next() != Some("proc") {
        return Err(io::Error::other("/proc is not a procfs mount"));
    }
    let options = filesystem_fields
        .nth(1)
        .ok_or_else(|| io::Error::other("procfs filesystem options are unavailable"))?;
    if mount_options
        .split(',')
        .chain(options.split(','))
        .any(|option| {
            (option == "hidepid" || option.starts_with("hidepid="))
                && !matches!(option, "hidepid=0" | "hidepid=off")
        })
    {
        return Err(io::Error::other("procfs hides processes"));
    }
    Ok(true)
}

#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
pub(super) fn wait_for_group_stop(
    proc_root: &Path,
    process_group: u32,
    deadline: Instant,
    job: Option<&Job>,
) -> Result<(), ProcessError> {
    while process_group_has_live_members(proc_root, process_group, deadline, job)? {
        let remaining = deadline.saturating_duration_since(Instant::now());
        thread::sleep(remaining.min(POLL_SLEEP));
    }
    Ok(())
}

#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
pub(super) fn process_group_has_live_members(
    proc_root: &Path,
    process_group: u32,
    deadline: Instant,
    job: Option<&Job>,
) -> Result<bool, ProcessError> {
    check_budget(deadline, job)?;
    for entry in fs::read_dir(proc_root).map_err(ProcessError::Read)? {
        check_budget(deadline, job)?;
        if process_is_live_in_group(&entry.map_err(ProcessError::Read)?, process_group)? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
fn process_is_live_in_group(
    entry: &fs::DirEntry,
    process_group: u32,
) -> Result<bool, ProcessError> {
    if entry
        .file_name()
        .to_str()
        .and_then(|name| name.parse::<u32>().ok())
        .is_none()
    {
        return Ok(false);
    }
    let stat = match fs::read_to_string(entry.path().join("stat")) {
        Ok(stat) => stat,
        // A process can disappear between listing procfs and reading its state
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                || error.raw_os_error() == Some(nix::libc::ESRCH) =>
        {
            return Ok(false);
        }
        Err(error) => return Err(ProcessError::Read(error)),
    };
    let (state, group, threads) = parse_process_group_stat(&stat).map_err(ProcessError::Read)?;
    // A zombie leader can still have threads that can write
    Ok(group == process_group && (!matches!(state, "Z" | "X" | "x") || threads > 1))
}

#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
fn parse_process_group_stat(stat: &str) -> io::Result<(&str, u32, u32)> {
    let (_, fields) = stat
        .rsplit_once(") ")
        .ok_or_else(|| io::Error::other("invalid process metadata"))?;
    let mut fields = fields.split_whitespace();
    let state = fields
        .next()
        .filter(|state| state.len() == 1)
        .ok_or_else(|| io::Error::other("invalid process state"))?;
    let group = fields
        .nth(1)
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| io::Error::other("invalid process group"))?;
    let threads = fields
        .nth(14)
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| io::Error::other("invalid process thread count"))?;
    Ok((state, group, threads))
}
