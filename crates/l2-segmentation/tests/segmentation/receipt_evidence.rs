use l2_segmentation::{
    AgentId, ControllerEventLedger, EvaluationStatus, Evaluator, Plan, Probe, ReceiptError,
    RuleExpectation, TxCommitment, TxReceipt, plan,
};

use super::support::{
    TestResult, first_result, healthy, healthy_status, iface, plan_input, planned_commitment,
    probe_at, tx_timing, win_receipt, win_timing,
};

const RUN: [u8; 16] = [0x41; 16];
const SRC: u8 = 0x51;
const DST: u8 = 0x61;

const fn dst_agent() -> Result<AgentId, l2_canary::AgentIdError> {
    AgentId::new([DST; 16])
}

fn deny_plan() -> TestResult<Plan> {
    Ok(plan(&plan_input(
        RUN,
        &[1, 2],
        &[(SRC, 1, 3), (DST, 2, 3)],
        &[(1, 2, RuleExpectation::Deny, 2)],
    )?)?)
}

fn record_probe(
    evaluator: &mut Evaluator,
    probe: Probe,
    marker: u8,
    interval: (u64, u64),
    drops: u64,
) -> TestResult {
    let seq = probe.sequence();
    let commitment = planned_commitment(probe, iface(3)?, marker)?;
    evaluator.record_commitment(commitment)?;
    evaluator.record_tx(TxReceipt::new(
        RUN,
        seq,
        iface(3)?,
        commitment.frame_hash(),
        tx_timing(RUN, seq, 11, 100 + seq, seq * 10 + 3)?,
    )?)?;
    evaluator.record_window(win_receipt(
        RUN,
        seq,
        dst_agent()?,
        iface(3)?,
        win_timing(
            RUN,
            seq,
            22,
            interval,
            [seq * 10 + 1, seq * 10 + 5, seq * 10 + 7],
        )?,
        (drops, true),
    )?)?;
    Ok(())
}

#[test]
fn silence_and_complete_absence_receipts() -> TestResult {
    let plan = deny_plan()?;
    let mut evaluator = Evaluator::new(&plan);
    assert_eq!(healthy_status(&evaluator)?, EvaluationStatus::Inconclusive);

    for probe in plan.probes() {
        let seq = probe.sequence();
        record_probe(
            &mut evaluator,
            *probe,
            u8::try_from(seq).unwrap_or(1),
            (90 + seq, 200 + seq),
            0,
        )?;
    }
    let report = evaluator.evaluate(&healthy());
    let result = first_result(&report)?;
    assert_eq!(result.status(), EvaluationStatus::Pass);
    assert_eq!(result.absence_evidence().len(), plan.probes().len());
    for evidence in result.absence_evidence() {
        assert_eq!(evidence.canary().run_id().into_bytes(), RUN);
        assert_eq!(
            (
                evidence.source_interface(),
                evidence.observation_interface()
            ),
            (iface(3)?, iface(3)?)
        );
        assert_eq!(evidence.frame_sha256(), evidence.transmit().frame_hash());
        assert!(
            evidence
                .window()
                .proves_complete_absence_for(evidence.transmit())
        );
    }
    Ok(())
}

#[test]
fn matching_and_lossy_windows_govern_deny_pass() -> TestResult {
    for (marker_base, drops, expected) in [
        (7_usize, 0, EvaluationStatus::Pass),
        (1, 1, EvaluationStatus::Inconclusive),
    ] {
        let plan = deny_plan()?;
        let mut evaluator = Evaluator::new(&plan);
        for (idx, probe) in plan.probes().iter().enumerate() {
            record_probe(
                &mut evaluator,
                *probe,
                u8::try_from(marker_base + idx)?,
                (90, 200),
                drops,
            )?;
        }
        assert_eq!(healthy_status(&evaluator)?, expected);
    }

    // Window without transmit stays inconclusive
    let plan = deny_plan()?;
    let mut evaluator = Evaluator::new(&plan);
    let seq = probe_at(&plan, 0)?.sequence();
    evaluator.record_window(win_receipt(
        RUN,
        seq,
        dst_agent()?,
        iface(3)?,
        win_timing(RUN, seq, 22, (90, 200), [1, 5, 7])?,
        (0, true),
    )?)?;
    assert_eq!(healthy_status(&evaluator)?, EvaluationStatus::Inconclusive);
    Ok(())
}

#[test]
fn tx_commitment_and_unknown_probe_rejections() -> TestResult {
    let plan = deny_plan()?;
    let probe = probe_at(&plan, 0)?;
    let seq = probe.sequence();
    let mut evaluator = Evaluator::new(&plan);

    let unknown = TxReceipt::new(RUN, 99, iface(3)?, [1; 32], tx_timing(RUN, 99, 11, 100, 3)?)?;
    assert_eq!(
        evaluator.record_tx(unknown),
        Err(ReceiptError::UnknownProbe)
    );

    let no_commit = TxReceipt::new(
        RUN,
        seq,
        iface(3)?,
        [1; 32],
        tx_timing(RUN, seq, 11, 100, 3)?,
    )?;
    assert_eq!(
        evaluator.record_tx(no_commit),
        Err(ReceiptError::MissingCommitment)
    );
    assert_eq!(healthy_status(&evaluator)?, EvaluationStatus::Inconclusive);

    let commitment = planned_commitment(probe, iface(3)?, 3)?;
    evaluator.record_commitment(commitment)?;
    assert_eq!(
        evaluator.record_commitment(planned_commitment(probe, iface(3)?, 4)?),
        Err(ReceiptError::ConflictingCommitment)
    );
    let bad_hash = TxReceipt::new(
        RUN,
        seq,
        iface(3)?,
        [2; 32],
        tx_timing(RUN, seq, 11, 100, 3)?,
    )?;
    assert_eq!(
        evaluator.record_tx(bad_hash),
        Err(ReceiptError::CommitmentMismatch)
    );
    assert_eq!(healthy_status(&evaluator)?, EvaluationStatus::Inconclusive);

    evaluator.record_tx(TxReceipt::new(
        RUN,
        seq,
        iface(3)?,
        commitment.frame_hash(),
        tx_timing(RUN, seq, 11, 100, 3)?,
    )?)?;
    assert_eq!(
        evaluator.record_commitment(commitment),
        Err(ReceiptError::LateCommitment)
    );
    Ok(())
}

#[test]
fn commitment_rejects_sentinel_invalid_frame() -> TestResult {
    let frame = [0_u8; 14];
    for (run, seq, bytes, expected) in [
        ([0; 16], 1, &frame[..], ReceiptError::ZeroRunId),
        (RUN, 0, &frame[..], ReceiptError::ZeroSequence),
        (RUN, 1, &[][..], ReceiptError::InvalidFrame),
    ] {
        assert_eq!(
            TxCommitment::from_frame_claim(run, seq, iface(3)?, bytes),
            Err(expected)
        );
    }
    let commitment = TxCommitment::from_frame_claim(RUN, 1, iface(3)?, &frame)?;
    assert_eq!(
        (
            commitment.run_id(),
            commitment.sequence(),
            commitment.interface()
        ),
        (RUN, 1, iface(3)?)
    );
    assert_ne!(commitment.frame_hash(), [0; 32]);
    assert_eq!(
        (commitment.frame_length(), commitment.planned_canary()),
        (u64::try_from(frame.len())?, None)
    );
    Ok(())
}

#[test]
fn controller_event_uniqueness_and_atomic_reservation() -> TestResult {
    let plan = deny_plan()?;
    let (first, second) = (probe_at(&plan, 0)?, probe_at(&plan, 1)?);

    // Transmit ordinal cannot be reused across probes or by a window role
    let mut evaluator = Evaluator::new(&plan);
    for probe in [first, second] {
        let commitment = planned_commitment(probe, iface(3)?, u8::try_from(probe.sequence())?)?;
        evaluator.record_commitment(commitment)?;
        let tx = TxReceipt::new(
            RUN,
            probe.sequence(),
            iface(3)?,
            commitment.frame_hash(),
            tx_timing(RUN, probe.sequence(), 11, 100 + probe.sequence(), 13)?,
        )?;
        if probe.sequence() == 1 {
            evaluator.record_tx(tx)?;
        } else {
            assert_eq!(
                evaluator.record_tx(tx),
                Err(ReceiptError::ControllerEventReuse { ordinal: 13 })
            );
        }
    }
    let role_collision = win_receipt(
        RUN,
        first.sequence(),
        dst_agent()?,
        iface(3)?,
        win_timing(RUN, first.sequence(), 22, (90, 200), [13, 15, 17])?,
        (0, true),
    )?;
    assert_eq!(
        evaluator.record_window(role_collision),
        Err(ReceiptError::ControllerEventReuse { ordinal: 13 })
    );

    // Failed window reservation leaves none of its ordinals claimed
    let mut win_eval = Evaluator::new(&plan);
    win_eval.record_window(win_receipt(
        RUN,
        first.sequence(),
        dst_agent()?,
        iface(3)?,
        win_timing(RUN, first.sequence(), 22, (90, 200), [11, 15, 17])?,
        (0, true),
    )?)?;
    assert_eq!(
        win_eval.record_window(win_receipt(
            RUN,
            second.sequence(),
            dst_agent()?,
            iface(3)?,
            win_timing(RUN, second.sequence(), 22, (90, 200), [14, 15, 18])?,
            (0, true)
        )?),
        Err(ReceiptError::ControllerEventReuse { ordinal: 15 })
    );
    win_eval.record_window(win_receipt(
        RUN,
        second.sequence(),
        dst_agent()?,
        iface(3)?,
        win_timing(RUN, second.sequence(), 22, (90, 200), [14, 16, 18])?,
        (0, true),
    )?)?;
    Ok(())
}

#[test]
fn per_evaluator_idempotence_and_max_controller_ordinals() -> TestResult {
    let plan = deny_plan()?;
    let probe = probe_at(&plan, 0)?;
    let commitment = planned_commitment(probe, iface(3)?, 22)?;
    let tx = TxReceipt::new(
        RUN,
        probe.sequence(),
        iface(3)?,
        commitment.frame_hash(),
        tx_timing(RUN, probe.sequence(), 11, 100, 13)?,
    )?;
    let window = win_receipt(
        RUN,
        probe.sequence(),
        dst_agent()?,
        iface(3)?,
        win_timing(RUN, probe.sequence(), 22, (90, 200), [11, 15, 17])?,
        (0, true),
    )?;

    let (mut first, mut second) = (Evaluator::new(&plan), Evaluator::new(&plan));
    for evaluator in [&mut first, &mut second] {
        evaluator.record_commitment(commitment)?;
        evaluator.record_tx(tx)?;
        evaluator.record_window(window)?;
    }
    first.record_tx(tx)?;
    first.record_window(window)?;

    // Maximum u64 controller ordinals must not wrap
    let max_commit = planned_commitment(probe, iface(3)?, 23)?;
    let max_tx = TxReceipt::new(
        RUN,
        probe.sequence(),
        iface(3)?,
        max_commit.frame_hash(),
        tx_timing(RUN, probe.sequence(), 11, 100, u64::MAX - 2)?,
    )?;
    let max_win = win_receipt(
        RUN,
        probe.sequence(),
        dst_agent()?,
        iface(3)?,
        win_timing(
            RUN,
            probe.sequence(),
            22,
            (90, 200),
            [u64::MAX - 3, u64::MAX - 1, u64::MAX],
        )?,
        (0, true),
    )?;
    assert!(max_win.causally_covers(max_tx));
    let mut max_eval = Evaluator::new(&plan);
    max_eval.record_commitment(max_commit)?;
    max_eval.record_tx(max_tx)?;
    max_eval.record_window(max_win)?;
    Ok(())
}

fn ledger_tx(run: [u8; 16], seq: u64, ordinal: u64) -> TestResult<TxReceipt> {
    Ok(TxReceipt::new(
        run,
        seq,
        iface(3)?,
        [0xab; 32],
        tx_timing(run, seq, 11, 100, ordinal)?,
    )?)
}

fn ledger_win(
    run: [u8; 16],
    seq: u64,
    events: [u64; 3],
) -> TestResult<l2_segmentation::ObservationWindowReceipt> {
    Ok(win_receipt(
        run,
        seq,
        dst_agent()?,
        iface(3)?,
        win_timing(run, seq, 22, (90, 200), events)?,
        (0, true),
    )?)
}

#[test]
fn event_ledger_run_scope() -> TestResult {
    let other_run = [0x99; 16];
    let tx = ledger_tx(RUN, 1, 13)?;
    let win = ledger_win(RUN, 1, [11, 15, 17])?;

    // Atomic bundle succeeds, is idempotent, and isolates ordinals per run ID
    let mut ledger = ControllerEventLedger::default();
    ledger.reserve_transmit_and_window(tx, win)?;
    ledger.reserve_transmit_and_window(tx, win)?;
    ledger.reserve_transmit_and_window(
        ledger_tx(other_run, 1, 13)?,
        ledger_win(other_run, 1, [11, 15, 17])?,
    )?;

    // Intra-batch collisions between transmit and any window event fail atomically
    for (tx_ord, expected_ord) in [(11, 11), (15, 15), (17, 17)] {
        let mut fresh = ControllerEventLedger::default();
        assert_eq!(
            fresh.reserve_transmit_and_window(ledger_tx(RUN, 1, tx_ord)?, win),
            Err(ReceiptError::ControllerEventReuse {
                ordinal: expected_ord,
            })
        );
        // None of the colliding batch's ordinals may remain reserved after failure
        fresh.reserve_transmit_and_window(tx, win)?;
    }

    // Pre-existing owner collision inside a bundle leaves all new ordinals unclaimed
    let mut partial = ControllerEventLedger::default();
    partial.reserve_transmit(tx)?;
    let colliding_tx = ledger_tx(RUN, 2, 23)?;
    assert_eq!(
        partial.reserve_transmit_and_window(colliding_tx, ledger_win(RUN, 2, [12, 13, 27])?),
        Err(ReceiptError::ControllerEventReuse { ordinal: 13 })
    );
    partial.reserve_transmit_and_window(colliding_tx, ledger_win(RUN, 2, [12, 25, 27])?)?;
    Ok(())
}

#[test]
fn event_ledger_enforces_capacity_bound() -> TestResult {
    let mut ledger = ControllerEventLedger::default();
    let full_bundles = ControllerEventLedger::MAX_EVENTS / 4;
    let mut last_bundle = None;
    for index in 0..full_bundles - 1 {
        let seq = u64::try_from(index + 1)?;
        let base = seq * 4;
        let tx = ledger_tx(RUN, seq, base + 1)?;
        let win = ledger_win(RUN, seq, [base, base + 2, base + 3])?;
        ledger.reserve_transmit_and_window(tx, win)?;
        last_bundle = Some((tx, win));
    }

    // Reserve two of the remaining four slots, then verify a 4-event bundle fails atomically
    let near_seq = u64::try_from(full_bundles)?;
    let near_base = near_seq * 4;
    ledger.reserve_transmit(ledger_tx(RUN, near_seq, near_base)?)?;
    ledger.reserve_transmit(ledger_tx(RUN, near_seq, near_base + 1)?)?;
    let overflow_seq = near_seq + 1;
    let overflow_base = overflow_seq * 4;
    assert_eq!(
        ledger.reserve_transmit_and_window(
            ledger_tx(RUN, overflow_seq, overflow_base + 1)?,
            ledger_win(
                RUN,
                overflow_seq,
                [overflow_base, overflow_base + 2, overflow_base + 3]
            )?,
        ),
        Err(ReceiptError::ControllerEventLimitExceeded {
            maximum: ControllerEventLedger::MAX_EVENTS,
        })
    );

    // Atomic rejection left the final two slots free, and idempotent replays still pass at capacity
    ledger.reserve_transmit(ledger_tx(RUN, near_seq, near_base + 2)?)?;
    ledger.reserve_transmit(ledger_tx(RUN, near_seq, near_base + 3)?)?;
    if let Some((tx, win)) = last_bundle {
        ledger.reserve_transmit_and_window(tx, win)?;
    }
    assert_eq!(
        ledger.reserve_transmit(ledger_tx(RUN, overflow_seq, overflow_base)?),
        Err(ReceiptError::ControllerEventLimitExceeded {
            maximum: ControllerEventLedger::MAX_EVENTS,
        })
    );
    Ok(())
}

#[test]
fn evaluator_invalid_receipts() -> TestResult {
    let planned = deny_plan()?;
    let probe = probe_at(&planned, 0)?;
    let seq = probe.sequence();
    let commitment = planned_commitment(probe, iface(3)?, 5)?;
    let mut evaluator = Evaluator::new(&planned);

    // Unknown probe is rejected for commitments and windows
    let foreign_commit = TxCommitment::from_frame_claim(RUN, 99, iface(3)?, &[0_u8; 14])?;
    assert_eq!(
        evaluator.record_commitment(foreign_commit),
        Err(ReceiptError::UnknownProbe)
    );
    assert_eq!(
        evaluator.record_window(ledger_win(RUN, 99, [1, 5, 7])?),
        Err(ReceiptError::UnknownProbe)
    );

    // Wrong receiver on a planned probe window is rejected
    let wrong_receiver_win = win_receipt(
        RUN,
        seq,
        AgentId::new([SRC; 16])?,
        iface(3)?,
        win_timing(RUN, seq, 22, (90, 200), [1, 5, 7])?,
        (0, true),
    )?;
    assert_eq!(
        evaluator.record_window(wrong_receiver_win),
        Err(ReceiptError::WrongReceiver)
    );

    // Identical commitment before record_tx is idempotent; conflicting tx/window fail
    evaluator.record_commitment(commitment)?;
    evaluator.record_commitment(commitment)?;
    evaluator.record_tx(TxReceipt::new(
        RUN,
        seq,
        iface(3)?,
        commitment.frame_hash(),
        tx_timing(RUN, seq, 11, 100, 13)?,
    )?)?;
    assert_eq!(
        evaluator.record_tx(TxReceipt::new(
            RUN,
            seq,
            iface(3)?,
            commitment.frame_hash(),
            tx_timing(RUN, seq, 11, 101, 14)?,
        )?),
        Err(ReceiptError::ConflictingReceipt)
    );

    let incomplete_win = win_receipt(
        RUN,
        seq,
        dst_agent()?,
        iface(3)?,
        win_timing(RUN, seq, 22, (90, 200), [11, 15, 17])?,
        (0, false),
    )?;
    evaluator.record_window(incomplete_win)?;
    assert_eq!(
        evaluator.record_window(ledger_win(RUN, seq, [11, 15, 17])?),
        Err(ReceiptError::ConflictingReceipt)
    );
    Ok(())
}

#[test]
fn incomplete_window_inconclusive() -> TestResult {
    let single_plan = plan_input(
        RUN,
        &[1, 2],
        &[(SRC, 1, 3), (DST, 2, 3)],
        &[(1, 2, RuleExpectation::Deny, 1)],
    )?
    .plan()?;
    let probe = probe_at(&single_plan, 0)?;
    let commitment = planned_commitment(probe, iface(3)?, 6)?;
    let mut evaluator = Evaluator::new(&single_plan);
    evaluator.record_commitment(commitment)?;
    evaluator.record_tx(TxReceipt::new(
        RUN,
        1,
        iface(3)?,
        commitment.frame_hash(),
        tx_timing(RUN, 1, 11, 100, 13)?,
    )?)?;
    evaluator.record_window(win_receipt(
        RUN,
        1,
        dst_agent()?,
        iface(3)?,
        win_timing(RUN, 1, 22, (90, 200), [11, 15, 17])?,
        (0, false),
    )?)?;

    let report = evaluator.evaluate(&healthy());
    let result = first_result(&report)?;
    assert_eq!(result.status(), EvaluationStatus::Inconclusive);
    assert_eq!(result.absence_evidence(), []);
    Ok(())
}
