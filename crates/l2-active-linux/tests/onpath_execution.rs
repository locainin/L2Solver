#![cfg(target_os = "linux")]

use std::{error::Error, io, path::Path, sync::atomic::AtomicBool, time::Duration};

use l2_active_linux::{
    ArpLabCompletion, ArpLabEvidence, ArpLabOutcome, evaluate_arp_lab_outcome,
    evaluate_arp_lab_run, run_arp_lab, run_isolated_arp_check, supports_isolated_arp_check,
};
use l2_onpath::{AssessmentStatus, CheckKind};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const SUPPORTED_CHECKS: [CheckKind; 4] = [
    CheckKind::ArpSpoofSusceptibility,
    CheckKind::GratuitousArp,
    CheckKind::GatewayConflict,
    CheckKind::HostConflict,
];

const UNSUPPORTED_CHECKS: [CheckKind; 4] = [
    CheckKind::Dai,
    CheckKind::ArpMitmProof,
    CheckKind::NdpSpoofSusceptibility,
    CheckKind::PortSecurity,
];

#[test]
fn supported_and_unsupported_checks_are_enforced() -> TestResult {
    for check in SUPPORTED_CHECKS {
        assert!(supports_isolated_arp_check(check));
    }
    let clean = ArpLabOutcome::new(
        ArpLabEvidence::NoRedirectionObserved,
        ArpLabCompletion::Confirmed,
        ArpLabCompletion::Confirmed,
        true,
        false,
    );
    let helper = Path::new(env!("CARGO_BIN_EXE_l2solver-active-helper"));
    for check in UNSUPPORTED_CHECKS {
        assert!(!supports_isolated_arp_check(check));
        let outcome_err = evaluate_arp_lab_outcome(check, clean)
            .err()
            .ok_or("expected unsupported check error")?;
        assert_eq!(outcome_err.kind(), io::ErrorKind::InvalidInput);

        let run_err = run_isolated_arp_check(
            helper,
            check,
            Duration::from_secs(5),
            &AtomicBool::new(false),
        )
        .err()
        .ok_or("expected unsupported run error")?;
        assert_eq!(run_err.kind(), io::ErrorKind::InvalidInput);
    }
    Ok(())
}

#[test]
fn authenticated_confirmed_outcomes_produce_defensible_verdicts() -> TestResult {
    for check in SUPPORTED_CHECKS {
        let vulnerable_outcome = ArpLabOutcome::new(
            ArpLabEvidence::RedirectionObserved,
            ArpLabCompletion::Confirmed,
            ArpLabCompletion::Confirmed,
            true,
            false,
        );
        let vuln = evaluate_arp_lab_outcome(check, vulnerable_outcome)?;
        assert_eq!(vuln.check(), check);
        assert_eq!(vuln.lab_run(), None);
        assert_eq!(vuln.outcome(), vulnerable_outcome);
        assert_eq!(vuln.status(), AssessmentStatus::Vulnerable);
        assert!(vuln.defensible_evidence());
        assert!(vuln.restoration_confirmed());
        assert!(vuln.topology_cleanup_confirmed());
        assert_eq!(vuln.limitations(), Vec::<String>::new());

        let protected_outcome = ArpLabOutcome::new(
            ArpLabEvidence::NoRedirectionObserved,
            ArpLabCompletion::Confirmed,
            ArpLabCompletion::Confirmed,
            true,
            false,
        );
        let prot = evaluate_arp_lab_outcome(check, protected_outcome)?;
        assert_eq!(prot.status(), AssessmentStatus::Protected);
        assert!(prot.defensible_evidence());
        assert!(prot.restoration_confirmed());
        assert!(prot.topology_cleanup_confirmed());
        assert_eq!(prot.limitations(), Vec::<String>::new());
    }
    Ok(())
}

const fn inconclusive_cases() -> [(ArpLabOutcome, bool, bool, &'static str); 6] {
    use ArpLabCompletion::{Confirmed, NotStarted, Unconfirmed};
    use ArpLabEvidence::{Incomplete, NoRedirectionObserved, RedirectionObserved};
    [
        (
            ArpLabOutcome::new(Incomplete, Confirmed, Confirmed, true, false),
            true,
            true,
            "capture loss",
        ),
        (
            ArpLabOutcome::new(RedirectionObserved, Confirmed, Confirmed, false, false),
            true,
            true,
            "not authenticated",
        ),
        (
            ArpLabOutcome::new(RedirectionObserved, Confirmed, Confirmed, true, true),
            true,
            true,
            "cancelled",
        ),
        (
            ArpLabOutcome::new(RedirectionObserved, Unconfirmed, Confirmed, true, false),
            false,
            true,
            "not restored",
        ),
        (
            ArpLabOutcome::new(NoRedirectionObserved, Confirmed, Unconfirmed, true, false),
            true,
            false,
            "topology cleanup",
        ),
        (
            ArpLabOutcome::new(RedirectionObserved, NotStarted, NotStarted, true, false),
            false,
            false,
            "cleanup",
        ),
    ]
}

#[test]
fn incomplete_unauthenticated_cancelled_and_unconfirmed_stay_inconclusive() -> TestResult {
    for (outcome, restored_ok, cleanup_ok, needle) in inconclusive_cases() {
        let execution = evaluate_arp_lab_outcome(CheckKind::ArpSpoofSusceptibility, outcome)?;
        assert_eq!(execution.status(), AssessmentStatus::Inconclusive);
        assert!(!execution.defensible_evidence());
        assert_eq!(execution.restoration_confirmed(), restored_ok);
        assert_eq!(execution.topology_cleanup_confirmed(), cleanup_ok);
        assert!(
            execution
                .limitations()
                .iter()
                .any(|item| item.contains(needle)),
            "expected limitation containing {needle:?}, got {:?}",
            execution.limitations()
        );
    }
    Ok(())
}

#[test]
fn cancelled_lab_run_evaluates_inconclusive_and_rejects_unwired_checks() -> TestResult {
    let helper = Path::new(env!("CARGO_BIN_EXE_l2solver-active-helper"));
    let run = run_arp_lab(helper, Duration::from_secs(10), &AtomicBool::new(true))?;
    assert!(run.cancelled());

    let err = evaluate_arp_lab_run(CheckKind::Dai, run)
        .err()
        .ok_or("expected invalid input for unwired check")?;
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    let execution = evaluate_arp_lab_run(CheckKind::ArpSpoofSusceptibility, run)?;
    assert_eq!(execution.lab_run(), Some(run));
    assert_eq!(execution.status(), AssessmentStatus::Inconclusive);
    assert!(!execution.defensible_evidence());
    assert!(!execution.restoration_confirmed());
    assert!(!execution.topology_cleanup_confirmed());
    assert!(
        execution
            .limitations()
            .iter()
            .any(|item| item.contains("cancelled"))
    );
    Ok(())
}

#[test]
fn live_isolated_namespace_arp_check_end_to_end() -> TestResult {
    let helper = Path::new(env!("CARGO_BIN_EXE_l2solver-active-helper"));
    let cancelled = AtomicBool::new(false);
    let execution = match run_isolated_arp_check(
        helper,
        CheckKind::ArpSpoofSusceptibility,
        Duration::from_secs(20),
        &cancelled,
    ) {
        Ok(execution) => execution,
        // Skip cleanly if unprivileged user namespaces are disabled on this kernel
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return Ok(()),
        Err(error) => return Err(error.into()),
    };

    let lab_run = execution.lab_run().ok_or("missing underlying ArpLabRun")?;
    assert!(!lab_run.cancelled());
    assert!(lab_run.authenticated());
    assert_eq!(
        lab_run.report().evidence(),
        ArpLabEvidence::RedirectionObserved
    );
    assert!(execution.restoration_confirmed());
    assert!(execution.topology_cleanup_confirmed());
    assert_eq!(execution.status(), AssessmentStatus::Vulnerable);
    assert!(execution.defensible_evidence());
    assert_eq!(execution.limitations(), Vec::<String>::new());
    Ok(())
}
