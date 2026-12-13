use std::net::IpAddr;

use l2_onpath::{
    AddressFamily, AssessmentPhase, AssessmentStatus, CheckKind, CleanupReceipt,
    NeighborDisposition, NeighborTransitionReceipt, ReceiptError, RunId, TxReceipt,
    neighbor::arp::{ArpAnnouncementKind, ArpScope, ValidatedArpAnnouncement},
};

use super::support::{
    RUN, Scenario, TestResult, assert_limitation, assert_receipt_err, budget_time,
    cleanup_commitment, endpoint, packet_ref, receiver_interface, result, session_armed,
    stim_receipt, transition, tx_timing, window_on,
};

fn typed_scenario(kind: ArpAnnouncementKind) -> TestResult<(Scenario, ValidatedArpAnnouncement)> {
    let mut scenario = Scenario::without_commitments()?;
    let (sender, observer) = (scenario.ep(0)?, scenario.ep(1)?);
    let subject = match kind {
        ArpAnnouncementKind::Control => sender,
        ArpAnnouncementKind::Conflict => {
            let sub = endpoint(3, 30)?;
            scenario.plan.add_endpoint(sub)?;
            scenario.plan.add_cleanup_commitment(
                sub.id(),
                sub.family(),
                cleanup_commitment(sub, 5)?,
            )?;
            sub
        }
    };
    let scope = ArpScope::new(scenario.stimulus, sender, observer, subject)?;
    let IpAddr::V4(address) = subject.binding().address() else {
        return Err("fixture requires IPv4".into());
    };
    let mac = sender.binding().mac().bytes();
    let mut frame = Vec::from([0xff; 6]);
    for chunk in [
        &mac[..],
        &[8, 6, 0, 1, 8, 0, 6, 4, 0, 1],
        &mac,
        &address.octets(),
        &[0; 6],
        &address.octets(),
    ] {
        frame.extend_from_slice(chunk);
    }
    let proof = ValidatedArpAnnouncement::from_frame(RunId::from_recorded(RUN)?, scope, &frame)?;
    scenario.plan.add_arp_announcement(proof)?;
    Ok((scenario, proof))
}

#[test]
fn receipt_correlation() -> TestResult {
    let (scenario, proof) = typed_scenario(ArpAnnouncementKind::Conflict)?;
    let mut session = session_armed(&scenario.plan)?;
    let commitment = proof.commitment();
    let wrong_hash = l2_onpath::TxCommitment::from_frame_claim(
        RUN,
        commitment.sequence(),
        commitment.interface(),
        b"different frame",
    )?;
    for (interface, hash, expected) in [
        (
            commitment.interface(),
            wrong_hash.frame_hash(),
            ReceiptError::CommitmentMismatch { sequence: 1 },
        ),
        (
            receiver_interface()?,
            commitment.frame_hash(),
            ReceiptError::InterfaceMismatch { sequence: 1 },
        ),
    ] {
        let tx = TxReceipt::new(RUN, 1, interface, hash, tx_timing(1, 15, 13)?)?;
        assert_receipt_err(
            session.record_stimulus(stim_receipt(scenario.stimulus, tx, 1)?, budget_time(4)?),
            expected,
        );
        assert_eq!(session.phase(), AssessmentPhase::EndpointsArmed);
    }
    let tx = TxReceipt::new(
        RUN,
        1,
        commitment.interface(),
        commitment.frame_hash(),
        tx_timing(1, 15, 13)?,
    )?;
    session.record_stimulus(stim_receipt(scenario.stimulus, tx, 1)?, budget_time(4)?)?;
    assert_eq!(
        (
            session.phase(),
            result(&session.evaluate())?.committed_stimuli()
        ),
        (AssessmentPhase::StimuliCommitted, 1)
    );
    Ok(())
}

#[test]
fn transition_gate() -> TestResult {
    assert_eq!(
        ReceiptError::ArpTransitionUnsupported { sequence: 1 }.to_string(),
        "ARP announcement transition for sequence 1 requires role-aware validation"
    );
    for kind in [ArpAnnouncementKind::Control, ArpAnnouncementKind::Conflict] {
        let (scenario, proof) = typed_scenario(kind)?;
        let mut session = session_armed(&scenario.plan)?;
        let c = proof.commitment();
        let tx = TxReceipt::new(RUN, 1, c.interface(), c.frame_hash(), tx_timing(1, 15, 13)?)?;
        session.record_stimulus(stim_receipt(scenario.stimulus, tx, 1)?, budget_time(4)?)?;
        let report = session.evaluate();
        let before = result(&report)?.clone();
        assert_eq!(
            (before.status(), before.defensible_evidence()),
            (AssessmentStatus::Inconclusive, false)
        );
        assert_limitation(&report, "physical qualification")?;

        let observer = proof.scope().observer();
        let observer_transition = NeighborTransitionReceipt::new(
            RUN,
            scenario.stimulus.id(),
            AddressFamily::Ipv4,
            NeighborDisposition::ConflictRejected,
            window_on(
                1,
                observer.id(),
                observer.interface(),
                (10, 21),
                (11, 15, 17),
            )?,
        )?;
        for receipt in [
            transition(scenario.stimulus, NeighborDisposition::ConflictRejected, 0)?,
            transition(scenario.stimulus, NeighborDisposition::ConflictAccepted, 0)?,
            observer_transition,
        ] {
            assert_receipt_err(
                session.record_transition(receipt, budget_time(100)?),
                ReceiptError::ArpTransitionUnsupported { sequence: 1 },
            );
            assert_eq!(session.phase(), AssessmentPhase::StimuliCommitted);
            assert_eq!(*result(&session.evaluate())?, before);
            assert_eq!(
                session.budget_usage(CheckKind::ArpSpoofSusceptibility),
                before.budget_usage()
            );
        }

        // Cleanup reuses a rejected window event and an earlier timestamp
        let ep = scenario.ep(0)?;
        let cleanup_tx = TxReceipt::new(
            RUN,
            3,
            ep.interface(),
            cleanup_commitment(ep, 3)?.frame_hash(),
            tx_timing(3, 33, 15)?,
        )?;
        session.record_cleanup(
            &CleanupReceipt::new(
                RUN,
                ep.interface(),
                ep.binding(),
                true,
                cleanup_tx,
                packet_ref(0xc1, 1)?,
            )?,
            budget_time(4)?,
        )?;
        assert_eq!(session.phase(), AssessmentPhase::CleanupInProgress);
    }
    Ok(())
}
