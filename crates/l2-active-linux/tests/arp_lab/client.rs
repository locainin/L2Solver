use std::{
    path::Path,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use crate::channel::{Channel, Peer};

use super::{helper_command, receive_final, stopped};
use crate::arp_lab::report::{ArpLabCompletion, ArpLabEvidence, ArpLabReport};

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
    let (channel, peer) = Channel::pair(Peer {
        pid: std::process::id(),
        uid: nix::unistd::getuid().as_raw(),
    })?;
    drop(peer);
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
    let (channel, _peer) = Channel::pair(Peer {
        pid: std::process::id(),
        uid: nix::unistd::getuid().as_raw(),
    })?;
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
    let preliminary = ArpLabReport::new(
        ArpLabEvidence::RedirectionObserved,
        ArpLabCompletion::Confirmed,
        ArpLabCompletion::NotStarted,
    );
    let report = stopped(false, true, Some(preliminary)).report();
    assert_eq!(report.evidence(), ArpLabEvidence::RedirectionObserved);
    assert_eq!(report.restoration(), ArpLabCompletion::Confirmed);
    assert_eq!(report.topology_cleanup(), ArpLabCompletion::Unconfirmed);
}
