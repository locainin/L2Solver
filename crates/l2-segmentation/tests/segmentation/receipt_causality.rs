use l2_segmentation::{
    AgentId, ClockDomainId, ClockStamp, ControllerEvent, EvaluationStatus, Evaluator,
    ObservationWindowTiming, Plan, ReceiptError, RuleExpectation, TxReceipt, TxTiming, plan,
};

use super::support::{
    TestResult, clock, healthy_status, iface, plan_input, planned_commitment, probe_at, tx_timing,
    win_receipt, win_timing,
};

const RUN: [u8; 16] = [0x71; 16];
const OTHER_RUN: [u8; 16] = [0x74; 16];
const SRC: u8 = 0x72;
const DST: u8 = 0x73;

fn deny_plan() -> TestResult<Plan> {
    Ok(plan(&plan_input(
        RUN,
        &[1, 2],
        &[(SRC, 1, 7), (DST, 2, 8)],
        &[(1, 2, RuleExpectation::Deny, 1)],
    )?)?)
}

#[test]
fn controller_causality_decides_coverage_across_local_domains() -> TestResult {
    for (tx_ticks, tx_event, expected) in [
        (9, 3, EvaluationStatus::Pass),
        (150, 8, EvaluationStatus::Inconclusive),
    ] {
        let plan = deny_plan()?;
        let probe = probe_at(&plan, 0)?;
        let commitment = planned_commitment(probe, iface(7)?, 2)?;
        let mut evaluator = Evaluator::new(&plan);
        evaluator.record_commitment(commitment)?;
        evaluator.record_tx(TxReceipt::new(
            RUN,
            probe.sequence(),
            iface(7)?,
            commitment.frame_hash(),
            tx_timing(RUN, 1, 11, tx_ticks, tx_event)?,
        )?)?;
        evaluator.record_window(win_receipt(
            RUN,
            probe.sequence(),
            AgentId::new([DST; 16])?,
            iface(8)?,
            win_timing(RUN, 1, 22, (100, 200), [1, 5, 7])?,
            (0, true),
        )?)?;
        assert_eq!(healthy_status(&evaluator)?, expected);
    }
    Ok(())
}

#[test]
fn clock_domains_and_controller_event_ordering_are_validated() -> TestResult {
    assert!(ClockDomainId::new([0; 16]).is_err());
    assert!(ClockStamp::new(ClockDomainId::new([1; 16])?, 0).is_err());
    for (run, seq, ord) in [([0; 16], 1, 1), (RUN, 0, 1), (RUN, 1, 0)] {
        assert!(ControllerEvent::new(run, seq, ord).is_err());
    }
    assert!(
        ObservationWindowTiming::new(
            clock(11, 10)?,
            clock(22, 20)?,
            ControllerEvent::new(RUN, 1, 1)?,
            ControllerEvent::new(RUN, 1, 2)?,
            ControllerEvent::new(RUN, 1, 3)?,
        )
        .is_err()
    );
    for (interval, events) in [
        ((20, 10), [1, 2, 3]),
        ((10, 20), [2, 2, 3]),
        ((10, 20), [3, 2, 4]),
        ((10, 20), [1, 3, 2]),
    ] {
        assert!(win_timing(RUN, 1, 11, interval, events).is_err());
    }
    Ok(())
}

#[test]
fn run_sequence_and_interface_identity_are_enforced() -> TestResult {
    let dst = AgentId::new([DST; 16])?;
    assert!(
        ObservationWindowTiming::new(
            clock(0x11, 10)?,
            clock(0x11, 20)?,
            ControllerEvent::new(RUN, 1, 1)?,
            ControllerEvent::new(OTHER_RUN, 1, 5)?,
            ControllerEvent::new(RUN, 1, 7)?,
        )
        .is_err()
    );
    let other_tx = TxTiming::new(clock(0x11, 10)?, ControllerEvent::new(OTHER_RUN, 1, 3)?);
    assert!(TxReceipt::new(RUN, 1, iface(7)?, [0x91; 32], other_tx).is_err());
    let other_win = win_timing(OTHER_RUN, 1, 0x11, (10, 20), [1, 5, 7])?;
    assert!(win_receipt(RUN, 1, dst, iface(8)?, other_win, (0, true)).is_err());

    assert_eq!(
        TxReceipt::new(
            RUN,
            2,
            iface(7)?,
            [0x41; 32],
            tx_timing(RUN, 1, 0x31, 10, 3)?
        ),
        Err(ReceiptError::ControllerSequenceMismatch)
    );
    assert_eq!(
        ObservationWindowTiming::new(
            clock(0x32, 10)?,
            clock(0x32, 20)?,
            ControllerEvent::new(RUN, 1, 1)?,
            ControllerEvent::new(RUN, 2, 5)?,
            ControllerEvent::new(RUN, 1, 7)?,
        ),
        Err(ReceiptError::ControllerSequenceMismatch)
    );
    let seq1_win = win_timing(RUN, 1, 0x32, (10, 20), [1, 5, 7])?;
    assert_eq!(
        win_receipt(RUN, 2, dst, iface(8)?, seq1_win, (0, true)),
        Err(ReceiptError::ControllerSequenceMismatch)
    );

    let plan = deny_plan()?;
    let probe = probe_at(&plan, 0)?;
    let mut evaluator = Evaluator::new(&plan);
    let commitment = planned_commitment(probe, iface(7)?, 2)?;
    evaluator.record_commitment(commitment)?;
    assert_eq!(
        evaluator.record_tx(TxReceipt::new(
            RUN,
            probe.sequence(),
            iface(8)?,
            commitment.frame_hash(),
            tx_timing(RUN, 1, 11, 9, 3)?,
        )?),
        Err(ReceiptError::InterfaceMismatch)
    );
    Ok(())
}
