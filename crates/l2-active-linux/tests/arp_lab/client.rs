use std::{
    io,
    path::Path,
    process::Command,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use rustix::process::{Pid, PidfdFlags, pidfd_open};

use crate::channel::{Channel, Peer};

use super::{
    HelperScope, Reports, collect_reports, finish_result, helper_command, interrupted_transport,
    receive, receive_final, stopped,
};
use crate::arp_lab::{
    channel, protocol,
    report::{ArpLabCompletion, ArpLabEvidence, ArpLabReport},
    scope::NamespaceSet,
};

fn current_scope() -> io::Result<HelperScope> {
    scope_for(std::process::id())
}

fn scope_for(pid: u32) -> io::Result<HelperScope> {
    let raw_pid = i32::try_from(pid).map_err(io::Error::other)?;
    let pidfd_pid = Pid::from_raw(raw_pid).ok_or_else(|| io::Error::other("invalid test pid"))?;
    Ok(HelperScope {
        pidfd: pidfd_open(pidfd_pid, PidfdFlags::empty())?,
        pid,
        namespaces: NamespaceSet::current()?,
    })
}

fn peer() -> Peer {
    Peer {
        pid: std::process::id(),
        uid: nix::unistd::getuid().as_raw(),
    }
}

fn preliminary() -> ArpLabReport {
    ArpLabReport::new(
        ArpLabEvidence::RedirectionObserved,
        ArpLabCompletion::Confirmed,
        ArpLabCompletion::NotStarted,
    )
}

fn final_report(evidence: ArpLabEvidence) -> ArpLabReport {
    ArpLabReport::new(
        evidence,
        ArpLabCompletion::Confirmed,
        ArpLabCompletion::Confirmed,
    )
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(1)
}

fn assert_report(
    report: ArpLabReport,
    ev: ArpLabEvidence,
    rest: ArpLabCompletion,
    clean: ArpLabCompletion,
) {
    assert_eq!(
        (
            report.evidence(),
            report.restoration(),
            report.topology_cleanup()
        ),
        (ev, rest, clean)
    );
}

fn collect(control: &Channel, scope: &HelperScope, limit: Instant) -> io::Result<Reports> {
    collect_reports(control, scope, limit, &AtomicBool::new(false))
}

#[test]
fn fixed_launcher() {
    let command = helper_command(Path::new("trusted-helper"), 10_000);
    assert_eq!(command.get_program(), "/usr/bin/setpriv");
    assert_eq!(
        command.get_args().collect::<Vec<_>>(),
        [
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
            "trusted-helper",
            "--arp-lab-supervisor",
            "10000",
        ]
    );
    assert!(command.get_envs().next().is_none());
}

#[test]
fn final_eof() -> io::Result<()> {
    let (channel, remote) = Channel::pair(peer())?;
    drop(remote);
    assert!(receive_final(&channel, deadline(), &AtomicBool::new(false))?.is_none());
    Ok(())
}

#[test]
fn final_cancelled() -> io::Result<()> {
    let (channel, _remote) = Channel::pair(peer())?;
    assert!(receive_final(&channel, deadline(), &AtomicBool::new(true))?.is_none());
    Ok(())
}

#[test]
fn preliminary_survives() {
    assert_report(
        stopped(false, true, Some(preliminary())).report(),
        ArpLabEvidence::RedirectionObserved,
        ArpLabCompletion::Confirmed,
        ArpLabCompletion::Unconfirmed,
    );
}

#[test]
fn stopped_after_authorization() {
    for cancelled in [false, true] {
        let run = stopped(cancelled, true, None);
        assert_eq!((run.cancelled(), run.authenticated()), (cancelled, true));
        assert_report(
            run.report(),
            ArpLabEvidence::Incomplete,
            ArpLabCompletion::Unconfirmed,
            ArpLabCompletion::Unconfirmed,
        );
    }
}

#[test]
fn stopped_before_launch() {
    let run = stopped(true, false, None);
    assert_eq!((run.cancelled(), run.authenticated()), (true, false));
    assert_eq!(
        (run.report().restoration(), run.report().topology_cleanup()),
        (ArpLabCompletion::NotStarted, ArpLabCompletion::NotStarted)
    );
}

#[test]
fn late_transport_errors() {
    use io::ErrorKind as K;
    for kind in [
        K::BrokenPipe,
        K::ConnectionReset,
        K::ConnectionAborted,
        K::TimedOut,
    ] {
        assert!(interrupted_transport(&kind.into()), "{kind:?}");
    }
    for kind in [K::PermissionDenied, K::InvalidData, K::WriteZero] {
        assert!(!interrupted_transport(&kind.into()), "{kind:?}");
    }
}

#[test]
fn final_closure_interrupted() -> io::Result<()> {
    use io::ErrorKind as K;
    let report = final_report(ArpLabEvidence::RedirectionObserved);
    for kind in [K::TimedOut, K::ConnectionReset, K::ConnectionAborted] {
        for cancelled in [false, true] {
            let run = finish_result(report, cancelled, Err(kind.into()))?;
            assert_eq!(
                (run.cancelled(), run.authenticated()),
                (cancelled, true),
                "{kind:?}"
            );
            assert_report(
                run.report(),
                ArpLabEvidence::RedirectionObserved,
                ArpLabCompletion::Confirmed,
                ArpLabCompletion::Unconfirmed,
            );
        }
    }
    Ok(())
}

#[test]
fn final_closure_validation() -> io::Result<()> {
    use io::ErrorKind as K;
    let report = final_report(ArpLabEvidence::NoRedirectionObserved);
    for cancelled in [false, true] {
        let run = finish_result(report, cancelled, Err(K::BrokenPipe.into()))?;
        assert_eq!((run.report(), run.cancelled()), (report, cancelled));
    }
    for kind in [K::PermissionDenied, K::InvalidData] {
        assert_eq!(
            finish_result(report, false, Err(kind.into()))
                .err()
                .map(|e| e.kind()),
            Some(kind),
            "{kind:?}"
        );
    }
    for record in [None, Some(vec![0xff])] {
        assert_eq!(
            finish_result(report, false, Ok(record))
                .err()
                .map(|e| e.kind()),
            Some(K::InvalidData)
        );
    }
    Ok(())
}

fn pending_cleanup() -> io::Result<(Channel, Channel, Instant)> {
    let (control, remote) = Channel::pair(peer())?;
    let limit = deadline();
    channel::send_record(&remote, &protocol::encode_report(preliminary()), limit)?;
    channel::send_record(&remote, &protocol::encode_cleanup_ready(), limit)?;
    Ok((control, Channel::from_owned(remote, peer())?, limit))
}

#[test]
fn cleanup_helper_exited() -> io::Result<()> {
    let (control, remote, limit) = pending_cleanup()?;
    let mut child = Command::new("true").spawn()?;
    // Pin the child before reaping it so the descriptor proves its exit
    let scope = scope_for(child.id());
    assert!(child.wait()?.success());
    let scope = scope?;
    assert_eq!(
        scope.revalidate().err().map(|e| e.kind()),
        Some(io::ErrorKind::NotFound)
    );

    let Reports::Stopped(Some(report)) = collect(&control, &scope, limit)? else {
        return Err(io::Error::other("expected interrupted cleanup"));
    };
    assert!(remote.try_receive(limit)?.is_none());
    assert_report(
        stopped(false, true, Some(report)).report(),
        preliminary().evidence(),
        ArpLabCompletion::Unconfirmed,
        ArpLabCompletion::Unconfirmed,
    );
    Ok(())
}

#[test]
fn cleanup_live_scope_missing() -> io::Result<()> {
    let mut scope = current_scope()?;
    // A missing proc entry alone cannot prove that the pinned process exited
    scope.pid = u32::MAX;
    let (control, remote, limit) = pending_cleanup()?;
    assert_eq!(
        collect(&control, &scope, limit).err().map(|e| e.kind()),
        Some(io::ErrorKind::NotFound)
    );
    assert!(remote.try_receive(limit)?.is_none());
    Ok(())
}

#[test]
fn cleanup_write_closed() -> io::Result<()> {
    let (control, remote, limit) = pending_cleanup()?;
    drop(remote);

    let Reports::Stopped(Some(report)) = collect(&control, &current_scope()?, limit)? else {
        return Err(io::Error::other("expected interrupted cleanup"));
    };
    assert_report(
        stopped(false, true, Some(report)).report(),
        ArpLabEvidence::RedirectionObserved,
        ArpLabCompletion::Confirmed,
        ArpLabCompletion::Unconfirmed,
    );
    Ok(())
}

#[test]
fn malformed_cleanup_rejected() -> io::Result<()> {
    let (control, remote) = Channel::pair(peer())?;
    let limit = deadline();
    channel::send_record(&remote, &protocol::encode_report(preliminary()), limit)?;
    channel::send_record(&remote, &[0xff], limit)?;
    drop(remote);
    assert_eq!(
        collect(&control, &current_scope()?, limit)
            .err()
            .map(|e| e.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    Ok(())
}

#[test]
fn wrong_peer_rejected() -> io::Result<()> {
    let (control, remote) = Channel::pair(Peer { pid: 0, ..peer() })?;
    let limit = deadline();
    channel::send_record(&remote, &protocol::encode_report(preliminary()), limit)?;
    assert_eq!(
        collect(&control, &current_scope()?, limit)
            .err()
            .map(|e| e.kind()),
        Some(io::ErrorKind::PermissionDenied)
    );
    Ok(())
}

#[test]
fn deadline_during_receive() -> io::Result<()> {
    let (control, _remote) = Channel::pair(peer())?;
    let fault = crate::channel::fault::InterruptedReceive::repeated(Duration::from_millis(5));
    let result = receive(
        &control,
        Instant::now() + Duration::from_millis(50),
        &AtomicBool::new(false),
    );
    assert!(crate::channel::fault::InterruptedReceive::attempts() > 0);
    drop(fault);
    assert!(result?.is_none());
    Ok(())
}
