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
fn final_eof() -> std::io::Result<()> {
    let (channel, remote) = Channel::pair(peer())?;
    drop(remote);
    assert!(
        receive_final(
            &channel,
            Instant::now() + Duration::from_secs(1),
            &AtomicBool::new(false),
        )?
        .is_none()
    );
    Ok(())
}

#[test]
fn final_cancelled() -> std::io::Result<()> {
    let (channel, _remote) = Channel::pair(peer())?;
    assert!(
        receive_final(
            &channel,
            Instant::now() + Duration::from_secs(1),
            &AtomicBool::new(true),
        )?
        .is_none()
    );
    Ok(())
}

#[test]
fn preliminary_survives() {
    let report = stopped(false, true, Some(preliminary())).report();
    assert_eq!(report.evidence(), ArpLabEvidence::RedirectionObserved);
    assert_eq!(report.restoration(), ArpLabCompletion::Confirmed);
    assert_eq!(report.topology_cleanup(), ArpLabCompletion::Unconfirmed);
}

#[test]
fn stopped_after_authorization() {
    for cancelled in [false, true] {
        let run = stopped(cancelled, true, None);
        assert_eq!(run.cancelled(), cancelled);
        assert!(run.authenticated());
        assert_eq!(run.report().evidence(), ArpLabEvidence::Incomplete);
        assert_eq!(run.report().restoration(), ArpLabCompletion::Unconfirmed);
        assert_eq!(
            run.report().topology_cleanup(),
            ArpLabCompletion::Unconfirmed
        );
    }
}

#[test]
fn stopped_before_launch() {
    let run = stopped(true, false, None);
    assert!(run.cancelled());
    assert!(!run.authenticated());
    assert_eq!(run.report().restoration(), ArpLabCompletion::NotStarted);
    assert_eq!(
        run.report().topology_cleanup(),
        ArpLabCompletion::NotStarted
    );
}

#[test]
fn late_transport_errors() {
    for kind in [
        io::ErrorKind::BrokenPipe,
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::ConnectionAborted,
        io::ErrorKind::TimedOut,
    ] {
        assert!(interrupted_transport(&kind.into()), "{kind:?}");
    }
    for kind in [
        io::ErrorKind::PermissionDenied,
        io::ErrorKind::InvalidData,
        io::ErrorKind::WriteZero,
    ] {
        assert!(!interrupted_transport(&kind.into()), "{kind:?}");
    }
}

#[test]
fn final_closure_interrupted() -> io::Result<()> {
    let final_report = final_report(ArpLabEvidence::RedirectionObserved);
    for kind in [
        io::ErrorKind::TimedOut,
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::ConnectionAborted,
    ] {
        for cancelled in [false, true] {
            let run = finish_result(final_report, cancelled, Err(kind.into()))?;
            assert_eq!(run.cancelled(), cancelled, "{kind:?}");
            assert!(run.authenticated(), "{kind:?}");
            assert_eq!(run.report().evidence(), ArpLabEvidence::RedirectionObserved);
            assert_eq!(run.report().restoration(), ArpLabCompletion::Confirmed);
            assert_eq!(
                run.report().topology_cleanup(),
                ArpLabCompletion::Unconfirmed
            );
        }
    }
    Ok(())
}

#[test]
fn final_closure_validation() -> io::Result<()> {
    let final_report = final_report(ArpLabEvidence::NoRedirectionObserved);
    let run = finish_result(final_report, false, Err(io::ErrorKind::BrokenPipe.into()))?;
    assert_eq!(run.report(), final_report);
    assert!(!run.cancelled());
    let cancelled = finish_result(final_report, true, Err(io::ErrorKind::BrokenPipe.into()))?;
    assert_eq!(cancelled.report(), final_report);
    assert!(cancelled.cancelled());
    for kind in [io::ErrorKind::PermissionDenied, io::ErrorKind::InvalidData] {
        assert!(
            matches!(finish_result(final_report, false, Err(kind.into())), Err(error) if error.kind() == kind),
            "{kind:?}"
        );
    }
    for record in [None, Some(vec![0xff])] {
        assert!(matches!(
            finish_result(final_report, false, Ok(record)),
            Err(error) if error.kind() == io::ErrorKind::InvalidData
        ));
    }
    Ok(())
}

fn pending_cleanup() -> io::Result<(Channel, Channel, Instant)> {
    let (control, remote) = Channel::pair(peer())?;
    let deadline = Instant::now() + Duration::from_secs(1);
    channel::send_record(&remote, &protocol::encode_report(preliminary()), deadline)?;
    channel::send_record(&remote, &protocol::encode_cleanup_ready(), deadline)?;
    Ok((control, Channel::from_owned(remote, peer())?, deadline))
}

#[test]
fn cleanup_helper_exited() -> io::Result<()> {
    let (control, remote, deadline) = pending_cleanup()?;
    let mut child = Command::new("true").spawn()?;
    // Pin the child before reaping it so the descriptor proves its exit
    let scope = scope_for(child.id());
    assert!(child.wait()?.success());
    let scope = scope?;
    assert!(matches!(scope.revalidate(), Err(error) if error.kind() == io::ErrorKind::NotFound));

    let Reports::Stopped(Some(report)) =
        collect_reports(&control, &scope, deadline, &AtomicBool::new(false))?
    else {
        return Err(io::Error::other("expected interrupted cleanup"));
    };
    assert!(remote.try_receive(deadline)?.is_none());
    let run = stopped(false, true, Some(report));
    assert_eq!(run.report().evidence(), preliminary().evidence());
    assert_eq!(run.report().restoration(), ArpLabCompletion::Unconfirmed);
    assert_eq!(
        run.report().topology_cleanup(),
        ArpLabCompletion::Unconfirmed
    );
    Ok(())
}

#[test]
fn cleanup_live_scope_missing() -> io::Result<()> {
    let mut scope = current_scope()?;
    // A missing proc entry alone cannot prove that the pinned process exited
    scope.pid = u32::MAX;
    let (control, remote, deadline) = pending_cleanup()?;
    let result = collect_reports(&control, &scope, deadline, &AtomicBool::new(false));
    assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::NotFound));
    assert!(remote.try_receive(deadline)?.is_none());
    Ok(())
}

#[test]
fn cleanup_write_closed() -> io::Result<()> {
    let (control, remote, deadline) = pending_cleanup()?;
    drop(remote);

    let Reports::Stopped(Some(report)) = collect_reports(
        &control,
        &current_scope()?,
        deadline,
        &AtomicBool::new(false),
    )?
    else {
        return Err(io::Error::other("expected interrupted cleanup"));
    };
    let run = stopped(false, true, Some(report));
    assert_eq!(run.report().evidence(), ArpLabEvidence::RedirectionObserved);
    assert_eq!(run.report().restoration(), ArpLabCompletion::Confirmed);
    assert_eq!(
        run.report().topology_cleanup(),
        ArpLabCompletion::Unconfirmed
    );
    Ok(())
}

#[test]
fn malformed_cleanup_rejected() -> io::Result<()> {
    let (control, remote) = Channel::pair(peer())?;
    let deadline = Instant::now() + Duration::from_secs(1);
    channel::send_record(&remote, &protocol::encode_report(preliminary()), deadline)?;
    channel::send_record(&remote, &[0xff], deadline)?;
    drop(remote);

    let result = collect_reports(
        &control,
        &current_scope()?,
        deadline,
        &AtomicBool::new(false),
    );
    assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::InvalidData));
    Ok(())
}

#[test]
fn wrong_peer_rejected() -> io::Result<()> {
    let (control, remote) = Channel::pair(Peer { pid: 0, ..peer() })?;
    let deadline = Instant::now() + Duration::from_secs(1);
    channel::send_record(&remote, &protocol::encode_report(preliminary()), deadline)?;

    let result = collect_reports(
        &control,
        &current_scope()?,
        deadline,
        &AtomicBool::new(false),
    );
    assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::PermissionDenied));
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
