use l2_canary::encode;
use l2_segmentation::{
    EvaluationStatus, Evaluator, PlannedCanaryFrame, ReceiptError, RuleExpectation, TxCommitment,
    TxReceipt,
};

use super::support::{
    RUN, TestResult, eth_frame, healthy_status, iface, key_for, plan_with_rule, probe_at,
    tx_timing, win_receipt, win_timing,
};

fn planned_frame(probe: l2_segmentation::Probe) -> TestResult<(PlannedCanaryFrame, usize)> {
    let canary = probe.canary()?;
    let key = key_for(&canary)?;
    let frame = eth_frame(&encode(&canary, &key)?, 2);
    Ok((
        PlannedCanaryFrame::from_probe(probe, &key, &frame)?,
        frame.len(),
    ))
}

#[test]
fn arbitrary_frame_cannot_canary_absence() -> TestResult {
    let plan = plan_with_rule(RuleExpectation::Deny, 1)?;
    let probe = probe_at(&plan, 0)?;
    let commitment = TxCommitment::from_frame_claim(
        RUN,
        probe.sequence(),
        iface(20)?,
        &eth_frame(&[0x55; 32], 2),
    )?;
    let mut evaluator = Evaluator::new(&plan);

    assert_eq!(
        evaluator.record_commitment(commitment),
        Err(ReceiptError::CommitmentCanaryMismatch)
    );
    assert_eq!(healthy_status(&evaluator)?, EvaluationStatus::Inconclusive);
    Ok(())
}

#[test]
fn planned_canary_wire_frame_receipt() -> TestResult {
    let plan = plan_with_rule(RuleExpectation::Deny, 1)?;
    let probe = probe_at(&plan, 0)?;
    let (planned, frame_len) = planned_frame(probe)?;
    let commitment = TxCommitment::from_planned_frame(&planned, iface(1)?);
    assert_eq!(commitment.frame_length(), u64::try_from(frame_len)?);

    let seq = probe.sequence();
    let transmit = TxReceipt::new(
        RUN,
        seq,
        iface(1)?,
        planned.frame_hash(),
        tx_timing(RUN, seq, 0x31, 150, 3)?,
    )?;
    let window = win_receipt(
        RUN,
        seq,
        probe.destination_agent_id(),
        iface(2)?,
        win_timing(RUN, seq, 0x32, (100, 200), [1, 5, 7])?,
        (0, true),
    )?;
    let mut evaluator = Evaluator::new(&plan);
    evaluator.record_commitment(commitment)?;
    evaluator.record_tx(transmit)?;
    evaluator.record_window(window)?;
    assert_eq!(healthy_status(&evaluator)?, EvaluationStatus::Pass);
    Ok(())
}

#[test]
fn commitment_and_absence_window_require_planned_interfaces() -> TestResult {
    let plan = plan_with_rule(RuleExpectation::Deny, 1)?;
    let probe = probe_at(&plan, 0)?;
    let (planned, _) = planned_frame(probe)?;
    let seq = probe.sequence();
    let mut evaluator = Evaluator::new(&plan);

    assert_eq!(
        evaluator.record_commitment(TxCommitment::from_planned_frame(&planned, iface(90)?)),
        Err(ReceiptError::SourceInterfaceMismatch)
    );
    evaluator.record_commitment(TxCommitment::from_planned_frame(&planned, iface(1)?))?;
    assert_eq!(healthy_status(&evaluator)?, EvaluationStatus::Inconclusive);

    evaluator.record_tx(TxReceipt::new(
        RUN,
        seq,
        iface(1)?,
        planned.frame_hash(),
        tx_timing(RUN, seq, 0x31, 150, 3)?,
    )?)?;
    let timing = win_timing(RUN, seq, 0x32, (100, 200), [1, 5, 7])?;
    assert_eq!(
        evaluator.record_window(win_receipt(
            RUN,
            seq,
            probe.destination_agent_id(),
            iface(91)?,
            timing,
            (0, true),
        )?),
        Err(ReceiptError::DestinationInterfaceMismatch)
    );
    evaluator.record_window(win_receipt(
        RUN,
        seq,
        probe.destination_agent_id(),
        iface(2)?,
        timing,
        (0, true),
    )?)?;
    assert_eq!(healthy_status(&evaluator)?, EvaluationStatus::Pass);
    Ok(())
}

#[test]
fn planned_canary_unrelated_authenticated_payload() -> TestResult {
    let plan = plan_with_rule(RuleExpectation::Allow, 1)?;
    let probe = probe_at(&plan, 0)?;
    let key = key_for(&probe.canary()?)?;
    let frame = eth_frame(&[0x66; l2_canary::WIRE_LEN], 2);
    assert!(PlannedCanaryFrame::from_probe(probe, &key, &frame).is_err());
    Ok(())
}
