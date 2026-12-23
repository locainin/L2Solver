use l2_canary::{AgentId, Canary, CanaryIdentity, KeyError, RunId, encode};
use l2_segmentation::{
    CommitmentSubject, EvaluationStatus, Evaluator, PlannedCanaryFrame, PlannedFrameError,
    ReceiptError, RuleExpectation, TxCommitment, TxReceipt,
};
use sha2::{Digest, Sha256};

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
    let plan = plan_with_rule(RuleExpectation::Allow, 2)?;
    let first = probe_at(&plan, 0)?;
    let second = probe_at(&plan, 1)?;
    let first_canary = first.canary()?;
    let second_canary = second.canary()?;
    let key = key_for(&first_canary)?;

    // Exact planned frame preserves wire bytes, hash, length, and canary subject
    let valid_wire = encode(&first_canary, &key)?;
    let valid_frame = eth_frame(&valid_wire, 2);
    let planned = PlannedCanaryFrame::from_canary(first_canary, &key, &valid_frame)?;
    assert_eq!(planned.canary(), first_canary);
    assert_eq!(planned.bytes(), valid_frame.as_slice());
    assert_eq!(
        planned.frame_hash(),
        <[u8; 32]>::from(Sha256::digest(&valid_frame))
    );
    assert_eq!(planned.frame_length(), u64::try_from(valid_frame.len())?);
    assert_eq!(
        TxCommitment::from_planned_frame(&planned, iface(1)?).subject(),
        CommitmentSubject::Canary(first_canary)
    );
    assert_eq!(
        TxCommitment::from_frame_claim(RUN, 1, iface(1)?, &valid_frame)?.subject(),
        CommitmentSubject::UnboundFrameClaim
    );

    // Arbitrary bytes or a different authenticated canary fail payload verification
    let arbitrary = eth_frame(&[0x66; l2_canary::WIRE_LEN], 2);
    assert_eq!(
        PlannedCanaryFrame::from_probe(first, &key, &arbitrary),
        Err(PlannedFrameError::CanaryPayloadMismatch)
    );
    let other_wire = encode(&second_canary, &key_for(&second_canary)?)?;
    assert_eq!(
        PlannedCanaryFrame::from_probe(first, &key, &eth_frame(&other_wire, 2)),
        Err(PlannedFrameError::CanaryPayloadMismatch)
    );

    // Non-canary EtherType and IEEE 802.3 length frames are rejected
    for field in [0x0800_u16, u16::try_from(valid_wire.len())?] {
        let mut wrong_field = Vec::with_capacity(14 + valid_wire.len());
        wrong_field.extend_from_slice(&[0x02, 0, 0, 0, 0, 2]);
        wrong_field.extend_from_slice(&[0x02, 0, 0, 0, 1, 2]);
        wrong_field.extend_from_slice(&field.to_be_bytes());
        wrong_field.extend_from_slice(&valid_wire);
        assert_eq!(
            PlannedCanaryFrame::from_probe(first, &key, &wrong_field),
            Err(PlannedFrameError::WrongEtherType)
        );
    }

    // Truncated Ethernet headers report structural decode errors
    assert!(matches!(
        PlannedCanaryFrame::from_probe(first, &key, &[0_u8; 10]),
        Err(PlannedFrameError::Frame(_))
    ));

    // A session key bound to another run cannot encode this probe's canary
    let foreign_canary = Canary::new(
        CanaryIdentity::new(
            RunId::from_recorded([0x99; 16])?,
            first_canary.source_agent_id(),
            AgentId::new([0x88; 16])?,
        )?,
        1,
        first_canary.nonce(),
    )?;
    let foreign_key = key_for(&foreign_canary)?;
    assert_eq!(
        PlannedCanaryFrame::from_probe(first, &foreign_key, &valid_frame),
        Err(PlannedFrameError::Key(KeyError::RunMismatch))
    );
    Ok(())
}
