use l2_onpath::{
    AssessmentPhase, AuthenticatedCanaryReceipt, CanaryArrivalReceipt, ControllerEvent, ID_LEN,
    ModelError, NeighborDisposition, ObservationWindowReceipt, ObservationWindowTiming,
    ReceiptError, SessionError, TxTiming,
};
use l2_segmentation::TxReceipt;

use super::support::{
    CanaryFixture, RUN, Scenario, TestResult, agent, assert_receipt_err, budget_time, canary_for,
    clock, iface, observed_at, packet_ref, receiver_interface, session_armed,
    session_at_transitions, stim_receipt, transmit_interface, tx, tx_timing, window_on,
};

#[test]
fn invalid_authentication_and_blocked_coverage_rejected() -> TestResult {
    let scenario = Scenario::blocked()?;
    let canary = canary_for(&scenario.plan)?;
    let mut session = session_at_transitions(&scenario, NeighborDisposition::ConflictRejected)?;
    let mut wire = canary.wire.clone();
    *wire
        .last_mut()
        .ok_or("encoded canary was unexpectedly empty")? ^= 1;
    assert!(
        session
            .record_canary_wire(
                &wire,
                &canary.key,
                CanaryFixture::evidence(
                    canary.tx()?,
                    canary.window(0, true)?,
                    receiver_interface()?,
                    27
                )?,
                budget_time(6)?,
            )
            .is_err()
    );

    // Loss, unfinished windows, and windows outside transmit cannot prove absence
    for bad_window in [
        canary.window(1, true)?,
        canary.window(0, false)?,
        canary.window_at_events((28, 30), (4, 5, 7))?,
        canary.window_at_events((25, 26), (4, 5, 7))?,
    ] {
        let mut s = session_at_transitions(&scenario, NeighborDisposition::ConflictRejected)?;
        assert!(
            s.record_blocked_canary_wire(
                &canary.wire,
                &canary.key,
                canary.tx()?,
                bad_window,
                packet_ref(0xb1, 1)?,
                budget_time(6)?,
            )
            .is_err()
        );
    }
    Ok(())
}

#[test]
fn arrived_canary_causality_and_lossy_window() -> TestResult {
    let scenario = Scenario::blocked()?;
    let mut session = session_at_transitions(&scenario, NeighborDisposition::ConflictRejected)?;
    let canary = canary_for(&scenario.plan)?;

    assert!(matches!(
        session.record_canary_wire(
            &canary.wire,
            &canary.key,
            CanaryFixture::evidence(
                canary.tx()?,
                canary.window_at_events((28, 30), (4, 5, 7))?,
                receiver_interface()?,
                29
            )?,
            budget_time(6)?,
        ),
        Err(SessionError::Model(ModelError::CausalCoverageMissing))
    ));
    assert_eq!(session.phase(), AssessmentPhase::TransitionsRecorded);

    // A directly observed packet does not depend on absence-quality evidence
    session.record_canary_wire(
        &canary.wire,
        &canary.key,
        CanaryFixture::evidence(
            canary.tx()?,
            canary.window(1, false)?,
            receiver_interface()?,
            27,
        )?,
        budget_time(6)?,
    )?;
    assert_eq!(session.phase(), AssessmentPhase::CanariesRecorded);
    Ok(())
}

#[test]
fn receiver_interface_and_event_reuse_rejected_without_mutation() -> TestResult {
    let scenario = Scenario::blocked()?;
    let mut session = session_at_transitions(&scenario, NeighborDisposition::ConflictRejected)?;
    let canary = canary_for(&scenario.plan)?;
    let seq = canary.canary.sequence();
    let unrelated = iface(99)?;
    let commit = scenario
        .plan
        .commitment(seq)
        .ok_or("missing canary commitment")?;
    let reused_tx = TxReceipt::new(
        RUN,
        seq,
        commit.interface(),
        commit.frame_hash(),
        tx_timing(seq, 27, 13)?,
    )?;

    let wrong_rx = window_on(
        seq,
        agent(1)?,
        receiver_interface()?,
        (25, 30),
        (21, 25, 27),
    )?;
    let cases = [
        (
            canary.tx()?,
            wrong_rx,
            receiver_interface()?,
            l2_segmentation::ReceiptError::WrongReceiver,
        ),
        (
            canary.tx()?,
            canary.window(0, true)?,
            transmit_interface()?,
            l2_segmentation::ReceiptError::ObservationInterfaceMismatch,
        ),
        (
            reused_tx,
            canary.window_at_events((25, 30), (12, 25, 27))?,
            receiver_interface()?,
            l2_segmentation::ReceiptError::ControllerEventReuse { ordinal: 13 },
        ),
    ];
    for (tx_r, win, obs_if, expected) in cases {
        let ev = CanaryFixture::evidence(tx_r, win, obs_if, 27)?;
        assert!(matches!(
            session.record_canary_wire(&canary.wire, &canary.key, ev, budget_time(6)?),
            Err(SessionError::Segmentation(err)) if err == expected
        ));
        assert_eq!(session.phase(), AssessmentPhase::TransitionsRecorded);
    }

    let unrelated_ev = CanaryFixture::evidence(
        canary.tx()?,
        window_on(seq, agent(2)?, unrelated, (25, 30), (21, 25, 27))?,
        unrelated,
        27,
    )?;
    assert_receipt_err(
        session.record_canary_wire(&canary.wire, &canary.key, unrelated_ev, budget_time(6)?),
        ReceiptError::ObservationInterfaceMismatch,
    );
    assert_eq!(session.phase(), AssessmentPhase::TransitionsRecorded);

    let ok_ev = CanaryFixture::evidence(
        canary.tx()?,
        canary.window(0, true)?,
        receiver_interface()?,
        27,
    )?;
    session.record_canary_wire(&canary.wire, &canary.key, ok_ev, budget_time(6)?)?;
    assert_eq!(session.phase(), AssessmentPhase::CanariesRecorded);
    Ok(())
}

#[test]
fn canary_transmit_and_arrival_reject_scope_mismatches() -> TestResult {
    let scenario = Scenario::blocked()?;
    let canary = canary_for(&scenario.plan)?;
    let seq = canary.canary.sequence();
    let verified = l2_canary::verify(l2_canary::UnverifiedCanary::new(&canary.wire), &canary.key)?;
    let arrival = CanaryArrivalReceipt::from_verified(
        verified,
        canary.window_at((26, 28))?,
        receiver_interface()?,
        observed_at(27)?,
        packet_ref(0xb1, 1)?,
    )?;

    let wrong_run = TxReceipt::new(
        [8; ID_LEN],
        seq,
        transmit_interface()?,
        [6; 32],
        TxTiming::new(clock(11, 27)?, ControllerEvent::new([8; ID_LEN], seq, 23)?),
    )?;
    let wrong_seq = TxReceipt::new(
        RUN,
        3,
        transmit_interface()?,
        [6; 32],
        tx_timing(3, 27, 33)?,
    )?;
    assert!(AuthenticatedCanaryReceipt::from_arrival(arrival, wrong_run).is_err());
    assert!(AuthenticatedCanaryReceipt::from_arrival(arrival, wrong_seq).is_err());

    let wrong_win_run = ObservationWindowReceipt::new(
        [8; ID_LEN],
        seq,
        agent(2)?,
        receiver_interface()?,
        ObservationWindowTiming::new(
            clock(22, 26)?,
            clock(22, 28)?,
            ControllerEvent::new([8; ID_LEN], seq, 21)?,
            ControllerEvent::new([8; ID_LEN], seq, 25)?,
            ControllerEvent::new([8; ID_LEN], seq, 27)?,
        )?,
        0,
        true,
    )?;
    for bad_window in [
        wrong_win_run,
        window_on(
            seq + 1,
            agent(2)?,
            receiver_interface()?,
            (26, 28),
            (31, 35, 37),
        )?,
        window_on(
            seq,
            agent(1)?,
            receiver_interface()?,
            (26, 28),
            (21, 25, 27),
        )?,
    ] {
        assert!(
            CanaryArrivalReceipt::from_verified(
                verified,
                bad_window,
                receiver_interface()?,
                observed_at(27)?,
                packet_ref(0xb1, 1)?
            )
            .is_err()
        );
    }
    Ok(())
}

#[test]
fn stimulus_and_canary_commitments_checked() -> TestResult {
    let scenario = Scenario::blocked()?;
    let seq = scenario.stimulus.sequence();
    let stim_hash = scenario
        .plan
        .commitment(seq)
        .ok_or("missing stimulus commitment")?
        .frame_hash();
    for (binding, hash, expected) in [
        (
            transmit_interface()?,
            [8; 32],
            ReceiptError::CommitmentMismatch { sequence: 1 },
        ),
        (
            receiver_interface()?,
            stim_hash,
            ReceiptError::InterfaceMismatch { sequence: 1 },
        ),
    ] {
        let mut session = session_armed(&scenario.plan)?;
        let bad_tx = TxReceipt::new(RUN, seq, binding, hash, tx_timing(seq, 15, 13)?)?;
        assert_receipt_err(
            session.record_stimulus(stim_receipt(scenario.stimulus, bad_tx, 1)?, budget_time(4)?),
            expected,
        );
        assert_eq!(session.phase(), AssessmentPhase::EndpointsArmed);
    }

    let no_commit = Scenario::without_commitments()?;
    let mut s = session_armed(&no_commit.plan)?;
    assert_receipt_err(
        s.record_stimulus(
            stim_receipt(no_commit.stimulus, tx(no_commit.stimulus)?, 1)?,
            budget_time(4)?,
        ),
        ReceiptError::MissingCommitment { sequence: 1 },
    );

    let mut s2 = session_at_transitions(&scenario, NeighborDisposition::ConflictRejected)?;
    let canary = canary_for(&scenario.plan)?;
    let bad_tx = TxReceipt::new(
        RUN,
        canary.canary.sequence(),
        transmit_interface()?,
        [9; 32],
        tx_timing(canary.canary.sequence(), 27, 23)?,
    )?;
    assert_receipt_err(
        s2.record_canary_wire(
            &canary.wire,
            &canary.key,
            CanaryFixture::evidence(bad_tx, canary.window(0, true)?, receiver_interface()?, 27)?,
            budget_time(6)?,
        ),
        ReceiptError::CommitmentMismatch { sequence: 2 },
    );

    let no_canary = Scenario::without_canary_commitment()?;
    let mut s3 = session_at_transitions(&no_canary, NeighborDisposition::ConflictRejected)?;
    let c3 = canary_for(&no_canary.plan)?;
    assert_receipt_err(
        s3.record_canary_wire(
            &c3.wire,
            &c3.key,
            CanaryFixture::evidence(c3.tx()?, c3.window(0, true)?, receiver_interface()?, 27)?,
            budget_time(6)?,
        ),
        ReceiptError::MissingCommitment { sequence: 2 },
    );
    Ok(())
}
