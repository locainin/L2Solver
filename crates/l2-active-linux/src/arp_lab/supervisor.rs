//! Private PID-1 supervisor for one authenticated ARP lab trial

use std::{
    fs,
    io::{self, Read},
    os::fd::AsFd,
    time::{Duration, Instant},
};

use nix::sys::socket::{SockType, getsockopt, setsockopt, sockopt::PassCred};

use super::{
    channel, privileges, protocol,
    report::{ArpLabCompletion, ArpLabReport},
    scope::{self, NamespaceSet},
    topology::Topology,
};

const MAX_TIMEOUT_MS: u64 = 30_000;

/// Run the isolated ARP lab supervisor on its inherited local channel
///
/// # Errors
/// Returns an error when isolation, authorization, the fixed trial, or reporting fails
pub fn run_supervisor(timeout_ms: u64) -> io::Result<()> {
    if !(1..=MAX_TIMEOUT_MS).contains(&timeout_ms) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid ARP lab timeout",
        ));
    }
    close_extra_descriptors()?;
    let input = io::stdin();
    if getsockopt(&input, nix::sys::socket::sockopt::SockType)? != SockType::SeqPacket {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ARP lab channel is not a seqpacket socket",
        ));
    }
    setsockopt(&input, PassCred, &true)?;
    rustix::io::fcntl_setfd(&input, rustix::io::FdFlags::CLOEXEC)?;
    let deadline = Instant::now()
        .checked_add(Duration::from_millis(timeout_ms))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid ARP lab deadline"))?;
    let result = serve(&input, deadline);
    if let Err(error) = &result {
        let _ = channel::send_record(&input, &crate::wire::error_record(error), deadline);
    }
    result
}

fn serve(channel: &impl AsFd, deadline: Instant) -> io::Result<()> {
    if std::process::id() != 1
        || !nix::unistd::getuid().is_root()
        || !nix::unistd::geteuid().is_root()
    {
        return Err(denied(
            "ARP lab supervisor is not private PID-namespace root",
        ));
    }
    let outer_uid = scope::current_uid()?;
    scope::current_loopback_only()?;
    privileges::restrict_supervisor()?;
    let status = scope::current_status()?;
    if status.parent != 0 || status.namespace_pid != 1 || !status.no_new_privs {
        return Err(denied("ARP lab supervisor isolation is incomplete"));
    }

    // No topology mutation occurs until the trusted launcher returns this challenge
    let mut challenge = [0; 16];
    getrandom::fill(&mut challenge).map_err(|error| io::Error::other(error.to_string()))?;
    channel::send_record(channel, &protocol::encode_hello(challenge), deadline)?;
    let authorization = channel::receive_parent(channel, deadline)?;
    if protocol::decode_authorization(&authorization)? != challenge {
        return Err(denied("ARP lab authorization challenge mismatch"));
    }
    channel::reject_queued(channel)?;

    // Namespace pins are opened only after the launcher has inspected inherited FDs
    let private_scope = NamespaceSet::current()?;
    let executable = std::env::current_exe()?;
    let mut topology = Topology::start(private_scope, outer_uid, &executable, deadline)?;
    let ready = protocol::encode_ready(topology.manifest())?;
    channel::send_record(channel, &ready, deadline)?;
    topology.revalidate(deadline)?;

    let trial = super::trial::run(topology.namespaces(), topology.roles(), deadline)
        .unwrap_or_else(|_| super::trial::TrialResult::incomplete());
    let preliminary = ArpLabReport::new(
        trial.evidence(),
        trial.restoration(),
        ArpLabCompletion::NotStarted,
    );
    channel::send_record(channel, &protocol::encode_report(preliminary), deadline)?;

    // A failed setns restoration makes further namespace commands untrustworthy
    if !trial.namespace_intact() {
        return Ok(());
    }
    // Cleanup begins only after the launcher proves this live process remains in scope
    channel::send_record(channel, &protocol::encode_cleanup_ready(), deadline)?;
    let cleanup_authorization = channel::receive_parent(channel, deadline)?;
    protocol::decode_cleanup_authorization(&cleanup_authorization)?;
    channel::reject_queued(channel)?;
    let cleanup = if topology.close(deadline).is_ok() {
        ArpLabCompletion::Confirmed
    } else {
        ArpLabCompletion::Unconfirmed
    };
    let final_report = ArpLabReport::new(trial.evidence(), trial.restoration(), cleanup);
    channel::send_record(channel, &protocol::encode_report(final_report), deadline)
}

/// Hold one role network namespace after permanently dropping all privilege
///
/// # Errors
/// Returns an error when privilege reduction or the supervisor pipe is invalid
pub fn run_role() -> io::Result<()> {
    close_extra_descriptors()?;
    if std::process::id() <= 1 {
        return Err(denied(
            "ARP lab role is outside the supervisor PID namespace",
        ));
    }
    privileges::drop_role_privileges()?;
    let status = scope::current_status()?;
    if status.parent != 1
        || status.namespace_pid != std::process::id()
        || !status.no_new_privs
        || status.inheritable != 0
        || status.permitted != 0
        || status.effective != 0
        || status.bounding != 0
        || status.ambient != 0
    {
        return Err(denied("ARP lab role retained privilege"));
    }
    let mut byte = [0];
    loop {
        match io::stdin().read(&mut byte) {
            Ok(0) => return Ok(()),
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ARP lab role received unexpected input",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

fn close_extra_descriptors() -> io::Result<()> {
    let names = fs::read_dir("/proc/thread-self/fd")?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    for name in names {
        let Some(descriptor) = name.to_str().and_then(|value| value.parse::<i32>().ok()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid inherited descriptor",
            ));
        };
        if descriptor > 2
            && let Err(error) = nix::unistd::close(descriptor)
            && error != nix::errno::Errno::EBADF
        {
            return Err(error.into());
        }
    }
    Ok(())
}

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}
