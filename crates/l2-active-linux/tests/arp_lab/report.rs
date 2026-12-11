use super::super::{ArpLabCompletion, ArpLabEvidence, ArpLabReport};

#[test]
fn accessors() {
    let report = ArpLabReport::new(
        ArpLabEvidence::RedirectionObserved,
        ArpLabCompletion::Unconfirmed,
        ArpLabCompletion::Confirmed,
    );

    assert_eq!(report.evidence(), ArpLabEvidence::RedirectionObserved);
    assert_eq!(report.restoration(), ArpLabCompletion::Unconfirmed);
    assert_eq!(report.topology_cleanup(), ArpLabCompletion::Confirmed);
}

#[test]
fn incomplete_default() {
    let report = ArpLabReport::incomplete();

    assert_eq!(report.evidence(), ArpLabEvidence::Incomplete);
    assert_eq!(report.restoration(), ArpLabCompletion::NotStarted);
    assert_eq!(report.topology_cleanup(), ArpLabCompletion::Unconfirmed);
}
