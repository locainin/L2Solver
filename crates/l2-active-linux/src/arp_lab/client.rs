//! Trusted launcher for the fixed private ARP lab supervisor

use std::{
    fs,
    io::{self, Read},
    os::{
        fd::{AsFd, OwnedFd},
        unix::{fs::MetadataExt, process::CommandExt},
    },
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

use nix::{
    poll::{PollFd, PollFlags, poll},
    sys::signal::{Signal, killpg},
    unistd::{Pid, getpgid},
};
use rustix::{
    process::{PidfdFlags, pidfd_open},
    thread::CapabilitySet,
};

use super::{
    channel, protocol,
    report::{ArpLabCompletion, ArpLabReport},
    scope::{self, NamespaceSet},
};
use crate::channel::{Channel, Peer};

const POLL_INTERVAL: Duration = Duration::from_millis(10);
const MAX_TIMEOUT_MS: u64 = 30_000;

/// One bounded ARP lab invocation, including cancellation state
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArpLabRun {
    report: ArpLabReport,
    cancelled: bool,
    authenticated: bool,
}

impl ArpLabRun {
    /// Return the evidence and independent cleanup states
    #[must_use]
    pub const fn report(self) -> ArpLabReport {
        self.report
    }

    /// Return whether caller cancellation ended the invocation
    #[must_use]
    pub const fn cancelled(self) -> bool {
        self.cancelled
    }

    /// Return whether the trusted launcher authenticated the isolated supervisor
    #[must_use]
    pub const fn authenticated(self) -> bool {
        self.authenticated
    }
}

/// Run one self-contained ARP redirection trial in fresh tool-owned namespaces
///
/// # Errors
/// Returns an error when the trusted helper cannot be launched or violates its protocol
pub fn run(helper: &Path, timeout: Duration, cancelled: &AtomicBool) -> io::Result<ArpLabRun> {
    let timeout_ms = timeout_millis(timeout)?;
    if !helper.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ARP lab helper path must be absolute",
        ));
    }
    if cancelled.load(Ordering::Acquire) {
        return Ok(stopped(true, false, None));
    }
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid ARP lab deadline"))?;
    let parent_scope = NamespaceSet::current()?;
    let caller_uid = nix::unistd::getuid().as_raw();
    let (local, remote) = channel::pair()?;
    let remote_pin = nix::unistd::dup(&remote)?;
    let child = helper_command(helper, timeout_ms)
        .stdin(Stdio::from(remote))
        .spawn()?;
    run_protocol(
        local,
        remote_pin,
        LabChild::new(child)?,
        &parent_scope,
        caller_uid,
        deadline,
        cancelled,
    )
}

fn run_protocol(
    local: OwnedFd,
    remote_pin: OwnedFd,
    mut child: LabChild,
    parent_scope: &NamespaceSet,
    caller_uid: u32,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<ArpLabRun> {
    let result = run_protocol_inner(
        local,
        remote_pin,
        &mut child,
        parent_scope,
        caller_uid,
        deadline,
        cancelled,
    );
    result.map_err(|error| child.diagnostic(error))
}

fn run_protocol_inner(
    local: OwnedFd,
    remote_pin: OwnedFd,
    child: &mut LabChild,
    parent_scope: &NamespaceSet,
    caller_uid: u32,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<ArpLabRun> {
    let Some((control, helper_scope)) = authorize(
        local,
        remote_pin,
        child,
        parent_scope,
        caller_uid,
        deadline,
        cancelled,
    )?
    else {
        return Ok(stopped(cancelled.load(Ordering::Acquire), false, None));
    };
    if !receive_ready(&control, &helper_scope, parent_scope, deadline, cancelled)? {
        return Ok(stopped(cancelled.load(Ordering::Acquire), true, None));
    }
    match collect_reports(&control, &helper_scope, deadline, cancelled)? {
        Reports::Stopped(report) => Ok(stopped(cancelled.load(Ordering::Acquire), true, report)),
        Reports::Final(report) => finish(&control, child, report, deadline, cancelled),
    }
}

fn authorize(
    local: OwnedFd,
    remote_pin: OwnedFd,
    child: &LabChild,
    parent_scope: &NamespaceSet,
    caller_uid: u32,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<Option<(Channel, HelperScope)>> {
    let Some(hello) = receive_initial(&local, deadline, cancelled)? else {
        if cancelled.load(Ordering::Acquire) {
            return Ok(None);
        }
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "ARP lab supervisor did not authenticate before the deadline",
        ));
    };
    let challenge = protocol::decode_hello(response(&hello.record)?)?;
    let helper_scope = HelperScope::prove(
        &hello,
        child.pid(),
        caller_uid,
        parent_scope,
        &remote_pin,
        child.stderr()?,
    )?;
    drop(remote_pin);
    let peer_pid =
        u32::try_from(hello.credentials.pid()).map_err(|_| denied("invalid ARP lab helper pid"))?;
    let control = Channel::from_owned(
        local,
        Peer {
            pid: peer_pid,
            uid: caller_uid,
        },
    )?;
    control.send(&protocol::encode_authorization(challenge), deadline)?;
    Ok(Some((control, helper_scope)))
}

fn receive_ready(
    control: &Channel,
    helper_scope: &HelperScope,
    parent_scope: &NamespaceSet,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<bool> {
    let Some(ready) = receive(control, deadline, cancelled)? else {
        return Ok(false);
    };
    parent_scope.revalidate_current()?;
    let manifest = protocol::decode_ready(response(&ready)?, parent_scope.network())?;
    helper_scope.revalidate()?;
    if manifest.namespace != helper_scope.namespaces.network() {
        return Err(denied("ARP lab manifest escaped its pinned namespace"));
    }
    Ok(true)
}

enum Reports {
    Stopped(Option<ArpLabReport>),
    Final(ArpLabReport),
}

fn collect_reports(
    control: &Channel,
    helper_scope: &HelperScope,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<Reports> {
    let Some(preliminary) = receive(control, deadline, cancelled)? else {
        return Ok(Reports::Stopped(None));
    };
    let preliminary = protocol::decode_report(response(&preliminary)?)?;
    if preliminary.topology_cleanup() != ArpLabCompletion::NotStarted {
        return Err(crate::wire::invalid_record());
    }
    let Some(cleanup_ready) = receive_final(control, deadline, cancelled)? else {
        return Ok(Reports::Stopped(Some(preliminary)));
    };
    protocol::decode_cleanup_ready(response(&cleanup_ready)?)?;
    if let Err(error) = helper_scope.revalidate() {
        // A missing namespace only proves interruption when the pinned helper exited
        if error.kind() == io::ErrorKind::NotFound && helper_scope.exited()? {
            return Ok(Reports::Stopped(Some(ArpLabReport::new(
                preliminary.evidence(),
                ArpLabCompletion::Unconfirmed,
                ArpLabCompletion::Unconfirmed,
            ))));
        }
        return Err(error);
    }
    // Keep validated evidence if cleanup authorization cannot reach the helper
    if let Err(error) = control.send(&protocol::encode_cleanup_authorization(), deadline) {
        if interrupted_transport(&error) {
            return Ok(Reports::Stopped(Some(preliminary)));
        }
        return Err(error);
    }
    let Some(final_report) = receive_final(control, deadline, cancelled)? else {
        return Ok(Reports::Stopped(Some(preliminary)));
    };
    let final_report = protocol::decode_report(response(&final_report)?)?;
    if final_report.evidence() != preliminary.evidence()
        || final_report.restoration() != preliminary.restoration()
        || final_report.topology_cleanup() == ArpLabCompletion::NotStarted
    {
        return Err(crate::wire::invalid_record());
    }
    Ok(Reports::Final(final_report))
}

fn receive_final(
    channel: &Channel,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<Option<Vec<u8>>> {
    match receive(channel, deadline, cancelled) {
        Err(error) if interrupted_transport(&error) => Ok(None),
        result => result,
    }
}

fn interrupted_transport(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::TimedOut
    )
}

fn finish(
    control: &Channel,
    child: &mut LabChild,
    final_report: ArpLabReport,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<ArpLabRun> {
    match child.wait(deadline, cancelled)? {
        Some(status) if status.success() => {
            // A successful helper must close its only protocol channel after the final report
            let closure = control.try_receive(deadline);
            finish_result(final_report, cancelled.load(Ordering::Acquire), closure)
        }
        Some(_) | None => Ok(stopped(
            cancelled.load(Ordering::Acquire),
            true,
            Some(final_report),
        )),
    }
}

fn finish_result(
    final_report: ArpLabReport,
    cancelled: bool,
    closure: io::Result<Option<Vec<u8>>>,
) -> io::Result<ArpLabRun> {
    match closure {
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(ArpLabRun {
            report: final_report,
            cancelled,
            authenticated: true,
        }),
        // The finding remains valid when closure cannot be confirmed
        Err(error) if interrupted_transport(&error) => {
            Ok(stopped(cancelled, true, Some(final_report)))
        }
        Ok(Some(_) | None) => Err(crate::wire::invalid_record()),
        Err(error) => Err(error),
    }
}

fn stopped(cancelled: bool, authenticated: bool, report: Option<ArpLabReport>) -> ArpLabRun {
    let report = report.map_or_else(
        || {
            if authenticated {
                // Authorization permits the helper to start even if no report arrived
                ArpLabReport::unconfirmed()
            } else {
                ArpLabReport::not_started()
            }
        },
        |current| {
            ArpLabReport::new(
                current.evidence(),
                current.restoration(),
                ArpLabCompletion::Unconfirmed,
            )
        },
    );
    ArpLabRun {
        report,
        cancelled,
        authenticated,
    }
}

fn timeout_millis(timeout: Duration) -> io::Result<u64> {
    let millis = u64::try_from(timeout.as_millis())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid ARP lab timeout"))?;
    if millis == 0 || millis > MAX_TIMEOUT_MS || Duration::from_millis(millis) != timeout {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid ARP lab timeout",
        ));
    }
    Ok(millis)
}

pub(super) fn helper_command(helper: &Path, timeout_ms: u64) -> Command {
    let mut command = Command::new("/usr/bin/setpriv");
    command
        .args([
            "--pdeathsig",
            "KILL",
            "--",
            "/usr/bin/unshare",
            "--user",
            "--map-root-user",
            "--net",
            "--mount",
            "--pid",
            "--fork",
            "--kill-child=KILL",
            "--mount-proc",
            "--",
        ])
        .arg(helper)
        .arg("--arp-lab-supervisor")
        .arg(timeout_ms.to_string())
        .env_clear()
        .process_group(0)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    command
}

fn receive_initial(
    socket: &OwnedFd,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<Option<channel::Message>> {
    loop {
        if stopped_now(deadline, cancelled) {
            return Ok(None);
        }
        let slice = deadline.min(Instant::now() + POLL_INTERVAL);
        match channel::receive_message(socket, slice) {
            Ok(message) => return Ok(Some(message)),
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
            Err(error) => return Err(error),
        }
    }
}

fn receive(
    channel: &Channel,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<Option<Vec<u8>>> {
    loop {
        if stopped_now(deadline, cancelled) {
            return Ok(None);
        }
        let wait = match channel.try_receive(deadline) {
            Ok(Some(record)) => return Ok(Some(record)),
            Ok(None) => channel.wait(nix::poll::PollFlags::POLLIN, deadline),
            Err(error) => Err(error),
        };
        match wait {
            Ok(()) => {}
            // The deadline can expire after the check above and before channel I/O
            Err(error) if error.kind() == io::ErrorKind::TimedOut && Instant::now() >= deadline => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        }
    }
}

fn stopped_now(deadline: Instant, cancelled: &AtomicBool) -> bool {
    cancelled.load(Ordering::Acquire) || Instant::now() >= deadline
}

fn response(record: &[u8]) -> io::Result<&[u8]> {
    if record.first() == Some(&crate::wire::ERROR) {
        let mut reader = crate::wire::Reader::new(record);
        reader.u8()?;
        return Err(crate::wire::read_error(&mut reader)?);
    }
    Ok(record)
}

struct HelperScope {
    pidfd: OwnedFd,
    pid: u32,
    namespaces: NamespaceSet,
}

impl HelperScope {
    fn prove(
        hello: &channel::Message,
        wrapper: u32,
        caller_uid: u32,
        parent: &NamespaceSet,
        remote: &OwnedFd,
        stderr: &std::process::ChildStderr,
    ) -> io::Result<Self> {
        let pid = hello.credentials.pid();
        if pid <= 0
            || hello.credentials.uid() != caller_uid
            || hello.credentials.gid() != nix::unistd::getgid().as_raw()
        {
            return Err(denied("unexpected ARP lab helper credentials"));
        }
        let pid_u32 = u32::try_from(pid).map_err(|_| denied("invalid ARP lab helper pid"))?;
        let status = scope::process_status(pid_u32)?;
        let setup = (CapabilitySet::NET_ADMIN
            | CapabilitySet::NET_RAW
            | CapabilitySet::SYS_ADMIN
            | CapabilitySet::SETPCAP)
            .bits();
        let inherited =
            (CapabilitySet::NET_ADMIN | CapabilitySet::SYS_ADMIN | CapabilitySet::SETPCAP).bits();
        let wrapper_pid =
            i32::try_from(wrapper).map_err(|_| denied("invalid ARP lab wrapper pid"))?;
        if status.parent != wrapper
            || status.namespace_pid != 1
            || !status.no_new_privs
            || status.inheritable != inherited
            || status.permitted != setup
            || status.effective != setup
            || status.bounding != setup
            || status.ambient != inherited
            || scope::process_uid(pid_u32)? != caller_uid
            || getpgid(Some(Pid::from_raw(pid)))? != Pid::from_raw(wrapper_pid)
        {
            return Err(denied("ARP lab helper process is outside its fixed scope"));
        }
        let namespaces = NamespaceSet::process(pid_u32)?;
        if !namespaces.all_differ(parent) {
            return Err(denied("ARP lab helper namespace was not isolated"));
        }
        scope::process_loopback_only(pid_u32)?;
        verify_descriptors(pid_u32, remote, stderr)?;
        let rustix_pid = rustix::process::Pid::from_raw(pid)
            .ok_or_else(|| denied("invalid ARP lab helper pid"))?;
        let pidfd = pidfd_open(rustix_pid, PidfdFlags::empty())?;
        namespaces.revalidate_process(pid_u32)?;
        Ok(Self {
            pidfd,
            pid: pid_u32,
            namespaces,
        })
    }

    fn revalidate(&self) -> io::Result<()> {
        self.namespaces.revalidate_process(self.pid)
    }

    fn exited(&self) -> io::Result<bool> {
        // A pidfd becomes readable on exit and stays bound to the original process
        let mut descriptors = [PollFd::new(self.pidfd.as_fd(), PollFlags::POLLIN)];
        poll(&mut descriptors, 0_u16)?;
        let [descriptor] = descriptors;
        Ok(descriptor
            .revents()
            .is_some_and(|flags| flags.contains(PollFlags::POLLIN)))
    }
}

fn verify_descriptors(
    pid: u32,
    remote: &OwnedFd,
    stderr: &std::process::ChildStderr,
) -> io::Result<()> {
    let root = format!("/proc/{pid}/fd");
    let mut names = fs::read_dir(&root)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    names.sort();
    if names != ["0", "1", "2"] {
        return Err(denied("ARP lab helper inherited descriptors"));
    }
    let expected = rustix::fs::fstat(remote)?;
    let expected_error = rustix::fs::fstat(stderr)?;
    let actual = fs::metadata(format!("{root}/0"))?;
    let actual_error = fs::metadata(format!("{root}/2"))?;
    if (actual.dev(), actual.ino()) != (expected.st_dev, expected.st_ino)
        || fs::read_link(format!("{root}/1"))? != Path::new("/dev/null")
        || (actual_error.dev(), actual_error.ino())
            != (expected_error.st_dev, expected_error.st_ino)
    {
        return Err(denied("ARP lab helper descriptors changed"));
    }
    Ok(())
}

struct LabChild {
    child: Option<Child>,
    group: Pid,
}

impl LabChild {
    fn new(child: Child) -> io::Result<Self> {
        let group = Pid::from_raw(
            i32::try_from(child.id()).map_err(|_| denied("invalid ARP lab wrapper pid"))?,
        );
        Ok(Self {
            child: Some(child),
            group,
        })
    }

    fn pid(&self) -> u32 {
        self.child.as_ref().map_or(0, Child::id)
    }

    fn stderr(&self) -> io::Result<&std::process::ChildStderr> {
        self.child
            .as_ref()
            .and_then(|child| child.stderr.as_ref())
            .ok_or_else(|| io::Error::other("missing ARP lab helper error pipe"))
    }

    fn wait(
        &mut self,
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> io::Result<Option<ExitStatus>> {
        loop {
            if stopped_now(deadline, cancelled) {
                self.terminate();
                return Ok(None);
            }
            let child = self
                .child
                .as_mut()
                .ok_or_else(|| io::Error::other("ARP lab helper already reaped"))?;
            if let Some(status) = child.try_wait()? {
                self.child.take();
                return Ok(Some(status));
            }
            thread::sleep(POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())));
        }
    }

    fn terminate(&mut self) {
        self.terminate_child();
    }

    fn diagnostic(&mut self, error: io::Error) -> io::Error {
        let details = self.terminate_with_output();
        if details.is_empty() {
            error
        } else {
            io::Error::new(
                error.kind(),
                format!("{error}; helper: {}", details.escape_debug()),
            )
        }
    }

    fn terminate_with_output(&mut self) -> String {
        let Some(mut child) = self.terminate_child() else {
            return String::new();
        };
        let mut details = String::new();
        if let Some(stderr) = child.stderr.take() {
            let _ = stderr.take(512).read_to_string(&mut details);
        }
        details
    }

    fn terminate_child(&mut self) -> Option<Child> {
        let mut child = self.child.take()?;
        if let Err(error) = killpg(self.group, Signal::SIGKILL)
            && error != nix::errno::Errno::ESRCH
        {
            let _ = child.kill();
        }
        let _ = child.wait();
        Some(child)
    }
}

impl Drop for LabChild {
    fn drop(&mut self) {
        self.terminate();
    }
}

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

#[cfg(test)]
#[path = "../../tests/arp_lab/client.rs"]
mod tests;
