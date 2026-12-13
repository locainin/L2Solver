use std::{error::Error, net::IpAddr};

use l2_onpath::{
    AddressFamily, AssessmentPhase, AssessmentPlan, AssessmentSession, AssessmentStatus, CheckKind,
    CleanupReceipt, NeighborDisposition, NeighborTransitionReceipt, ObservationWindowReceipt,
    ReceiptError, RunId, SessionError, StimulusReceipt, TxReceipt,
    neighbor::arp::{ArpAnnouncementKind, ArpScope, ValidatedArpAnnouncement},
};

use super::support::{
    RUN, Scenario, advance_to_armed, budget_time, budget_timebase, cleanup_commitment, endpoint,
    packet_ref, receiver_interface, result, transition, tx_timing, window_timing,
};

fn typed_scenario(
    kind: ArpAnnouncementKind,
) -> Result<(Scenario, ValidatedArpAnnouncement), Box<dyn Error>> {
    let mut scenario = Scenario::without_commitments()?;
    let sender = *scenario.plan.endpoints().first().ok_or("missing sender")?;
    let observer = *scenario.plan.endpoints().get(1).ok_or("missing observer")?;
    let subject = match kind {
        ArpAnnouncementKind::Control => sender,
        ArpAnnouncementKind::Conflict => {
            let subject = endpoint(3, 30)?;
            scenario.plan.add_endpoint(subject)?;
            scenario.plan.add_cleanup_commitment(
                subject.id(),
                subject.family(),
                cleanup_commitment(subject, 5)?,
            )?;
            subject
        }
    };
    let scope = ArpScope::new(scenario.stimulus, sender, observer, subject)?;
    let IpAddr::V4(address) = subject.binding().address() else {
        return Err("fixture requires IPv4".into());
    };
    let mac = sender.binding().mac().bytes();
    let mut frame = Vec::from([0xff; 6]);
    frame.extend_from_slice(&mac);
    frame.extend_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
    frame.extend_from_slice(&mac);
    frame.extend_from_slice(&address.octets());
    frame.extend_from_slice(&[0; 6]);
    frame.extend_from_slice(&address.octets());
    let proof = ValidatedArpAnnouncement::from_frame(RunId::from_recorded(RUN)?, scope, &frame)?;
    scenario.plan.add_arp_announcement(proof)?;
    Ok((scenario, proof))
}

#[test]
fn receipt_correlation() -> Result<(), Box<dyn Error>> {
    let (scenario, proof) = typed_scenario(ArpAnnouncementKind::Conflict)?;
    let mut session = AssessmentSession::new(&scenario.plan, budget_timebase()?);
    advance_to_armed(&mut session, &scenario.plan)?;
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
        let receipt = StimulusReceipt::new(RUN, scenario.stimulus.id(), tx, packet_ref(0xa1, 1)?)?;
        assert!(
            matches!(session.record_stimulus(receipt, budget_time(4)?), Err(SessionError::Receipt(error)) if error == expected)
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
    session.record_stimulus(
        StimulusReceipt::new(RUN, scenario.stimulus.id(), tx, packet_ref(0xa1, 1)?)?,
        budget_time(4)?,
    )?;
    assert_eq!(session.phase(), AssessmentPhase::StimuliCommitted);
    assert_eq!(result(&session.evaluate())?.committed_stimuli(), 1);
    Ok(())
}

#[test]
fn transition_gate() -> Result<(), Box<dyn Error>> {
    for kind in [ArpAnnouncementKind::Control, ArpAnnouncementKind::Conflict] {
        let (scenario, proof) = typed_scenario(kind)?;
        let mut session = AssessmentSession::new(&scenario.plan, budget_timebase()?);
        advance_to_armed(&mut session, &scenario.plan)?;
        let commitment = proof.commitment();
        let tx = TxReceipt::new(
            RUN,
            1,
            commitment.interface(),
            commitment.frame_hash(),
            tx_timing(1, 15, 13)?,
        )?;
        session.record_stimulus(
            StimulusReceipt::new(RUN, scenario.stimulus.id(), tx, packet_ref(0xa1, 1)?)?,
            budget_time(4)?,
        )?;
        let before = result(&session.evaluate())?.clone();
        assert_eq!(before.status(), AssessmentStatus::Inconclusive);
        assert!(!before.defensible_evidence());
        assert!(
            before
                .limitations()
                .iter()
                .any(|text| text.contains("physical qualification"))
        );

        for disposition in [
            NeighborDisposition::ConflictRejected,
            NeighborDisposition::ConflictAccepted,
        ] {
            let receipt = transition(scenario.stimulus, disposition, 0)?;
            assert!(matches!(
                session.record_transition(receipt, budget_time(100)?),
                Err(SessionError::Receipt(
                    ReceiptError::ArpTransitionUnsupported { sequence: 1 }
                ))
            ));
            assert_eq!(session.phase(), AssessmentPhase::StimuliCommitted);
            assert_eq!(*result(&session.evaluate())?, before);
            assert_eq!(
                session.budget_usage(CheckKind::ArpSpoofSusceptibility),
                before.budget_usage()
            );
        }
        assert_eq!(
            ReceiptError::ArpTransitionUnsupported { sequence: 1 }.to_string(),
            "ARP announcement transition for sequence 1 requires role-aware validation"
        );

        let observer = proof.scope().observer();
        let window = ObservationWindowReceipt::new(
            RUN,
            1,
            observer.id(),
            observer.interface(),
            window_timing(1, (10, 21), (11, 15, 17))?,
            0,
            true,
        )?;
        let observer_transition = NeighborTransitionReceipt::new(
            RUN,
            scenario.stimulus.id(),
            AddressFamily::Ipv4,
            NeighborDisposition::ConflictRejected,
            window,
        )?;
        assert!(matches!(
            session.record_transition(observer_transition, budget_time(100)?),
            Err(SessionError::Receipt(
                ReceiptError::ArpTransitionUnsupported { sequence: 1 }
            ))
        ));
        assert_eq!(*result(&session.evaluate())?, before);

        cleanup_reuses_rejected_event(&mut session, &scenario.plan)?;
    }
    Ok(())
}

fn cleanup_reuses_rejected_event(
    session: &mut AssessmentSession,
    plan: &AssessmentPlan,
) -> Result<(), Box<dyn Error>> {
    // Cleanup reuses a rejected window event and an earlier timestamp
    let endpoint = plan.endpoints().first().ok_or("missing endpoint")?;
    let cleanup = cleanup_commitment(*endpoint, 3)?;
    let cleanup_tx = TxReceipt::new(
        RUN,
        3,
        endpoint.interface(),
        cleanup.frame_hash(),
        tx_timing(3, 33, 15)?,
    )?;
    session.record_cleanup(
        &CleanupReceipt::new(
            RUN,
            endpoint.interface(),
            endpoint.binding(),
            true,
            cleanup_tx,
            packet_ref(0xc1, 1)?,
        )?,
        budget_time(4)?,
    )?;
    assert_eq!(session.phase(), AssessmentPhase::CleanupInProgress);
    Ok(())
}
