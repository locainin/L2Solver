#![cfg(target_os = "linux")]

use std::{error::Error, path::Path, process::Command, sync::atomic::AtomicBool, time::Duration};

use l2_active_linux::{ArpLabCompletion, ArpLabEvidence, run_arp_lab};

#[test]
fn helper_arguments() -> Result<(), Box<dyn Error>> {
    let helper = env!("CARGO_BIN_EXE_l2solver-active-helper");
    for arguments in [
        vec!["--arp-lab-supervisor"],
        vec!["--arp-lab-supervisor", "0"],
        vec!["--arp-lab-supervisor", "1000", "extra"],
        vec!["--arp-lab-role", "extra"],
        vec!["--not-a-helper-mode"],
    ] {
        assert!(!Command::new(helper).args(arguments).status()?.success());
    }
    Ok(())
}

#[test]
fn cancelled() -> Result<(), Box<dyn Error>> {
    let result = run_arp_lab(
        Path::new(env!("CARGO_BIN_EXE_l2solver-active-helper")),
        Duration::from_secs(10),
        &AtomicBool::new(true),
    )?;
    assert!(result.cancelled());
    assert!(!result.authenticated());
    assert_eq!(result.report().evidence(), ArpLabEvidence::Incomplete);
    assert_eq!(
        result.report().topology_cleanup(),
        ArpLabCompletion::NotStarted
    );
    Ok(())
}

#[test]
fn private_lab() -> Result<(), Box<dyn Error>> {
    let result = run_arp_lab(
        Path::new(env!("CARGO_BIN_EXE_l2solver-active-helper")),
        Duration::from_secs(20),
        &AtomicBool::new(false),
    )?;
    assert!(!result.cancelled());
    assert!(result.authenticated());
    assert_eq!(
        result.report().evidence(),
        ArpLabEvidence::RedirectionObserved
    );
    assert_eq!(result.report().restoration(), ArpLabCompletion::Confirmed);
    assert_eq!(
        result.report().topology_cleanup(),
        ArpLabCompletion::Confirmed
    );
    Ok(())
}
