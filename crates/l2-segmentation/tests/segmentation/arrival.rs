use l2_canary::{AgentId, Canary, SessionKey, encode};
use l2_segmentation::{
    EvaluationError, EvaluationStatus, Evaluator, ObservationDisposition, ObservationRejection,
    Plan, Probe, ReceiptError, RuleExpectation,
};

use super::support::{
    RUN, TestResult, clock, healthy_status, iface, key_for, packet_ref, plan_with_rule, probe_at,
    record_transmit, win_receipt, win_timing,
};

fn setup(
    expectation: RuleExpectation,
    attempts: u8,
) -> TestResult<(Plan, Probe, Canary, SessionKey, Vec<u8>)> {
    let plan = plan_with_rule(expectation, attempts)?;
    let probe = probe_at(&plan, 0)?;
    let canary = probe.canary()?;
    let key = key_for(&canary)?;
    let wire = encode(&canary, &key)?.to_vec();
    Ok((plan, probe, canary, key, wire))
}

fn default_window(
    probe: Probe,
    receiver: AgentId,
    ifindex: u32,
    domain: u8,
    events: [u64; 3],
) -> TestResult<l2_segmentation::ObservationWindowReceipt> {
    let timing = win_timing(RUN, probe.sequence(), domain, (100, 200), events)?;
    Ok(win_receipt(
        RUN,
        probe.sequence(),
        receiver,
        iface(ifindex)?,
        timing,
        (0, true),
    )?)
}

#[test]
fn wrong_observation_points_cannot_prove_destination_arrival() -> TestResult {
    let (plan, probe, _, key, wire) = setup(RuleExpectation::Deny, 1)?;
    let seq = probe.sequence();
    let events = [seq * 10 + 1, seq * 10 + 5, seq * 10 + 7];

    for (receiver, ifindex, domain, pkt) in [
        (probe.source_agent_id(), 10, 0x21, 41),
        (AgentId::new([0x77; 16])?, 11, 0x22, 42),
    ] {
        let mut evaluator = Evaluator::new(&plan);
        let window = default_window(probe, receiver, ifindex, domain, events)?;
        assert_eq!(
            evaluator.observe_wire(
                &wire,
                &key,
                window,
                iface(ifindex)?,
                clock(domain, 150)?,
                packet_ref(0x88, pkt)?,
            )?,
            ObservationDisposition::Ignored(ObservationRejection::WrongObservationPoint)
        );
        assert_eq!(healthy_status(&evaluator)?, EvaluationStatus::Inconclusive);
    }
    Ok(())
}

#[test]
fn destination_observation_rejects_interface_and_stamp_mismatches() -> TestResult {
    let cases = [
        (
            RuleExpectation::Allow,
            2,
            13,
            0x23,
            0x23,
            150,
            ReceiptError::ObservationInterfaceMismatch,
        ),
        (
            RuleExpectation::Deny,
            90,
            90,
            0x27,
            0x27,
            150,
            ReceiptError::DestinationInterfaceMismatch,
        ),
        (
            RuleExpectation::Allow,
            2,
            2,
            0x24,
            0x25,
            150,
            ReceiptError::ClockDomainMismatch,
        ),
        (
            RuleExpectation::Allow,
            2,
            2,
            0x24,
            0x24,
            201,
            ReceiptError::ObservationOutsideWindow,
        ),
    ];

    for (exp, win_if, obs_if, win_dom, obs_dom, ticks, expected) in cases {
        let (plan, probe, _, key, wire) = setup(exp, 1)?;
        let seq = probe.sequence();
        let events = [seq * 10 + 1, seq * 10 + 5, seq * 10 + 7];
        let window = default_window(probe, probe.destination_agent_id(), win_if, win_dom, events)?;
        let mut evaluator = Evaluator::new(&plan);
        assert_eq!(
            evaluator.observe_wire(
                &wire,
                &key,
                window,
                iface(obs_if)?,
                clock(obs_dom, ticks)?,
                packet_ref(0x88, 44)?,
            ),
            Err(EvaluationError::Receipt(expected))
        );
        assert_eq!(healthy_status(&evaluator)?, EvaluationStatus::Inconclusive);
    }
    Ok(())
}

#[test]
fn destination_observation_direct_arrival_evidence() -> TestResult {
    let (plan, probe, canary, key, wire) = setup(RuleExpectation::Deny, 1)?;
    let seq = probe.sequence();
    let window = default_window(
        probe,
        probe.destination_agent_id(),
        2,
        0x26,
        [seq * 10 + 1, seq * 10 + 5, seq * 10 + 7],
    )?;
    let mut evaluator = Evaluator::new(&plan);
    record_transmit(&mut evaluator, &canary, &key, &wire)?;

    assert_eq!(
        evaluator.observe_wire(
            &wire,
            &key,
            window,
            iface(2)?,
            clock(0x26, 150)?,
            packet_ref(0x88, 45)?,
        )?,
        ObservationDisposition::Accepted
    );
    assert_eq!(healthy_status(&evaluator)?, EvaluationStatus::Fail);
    Ok(())
}

#[test]
fn destination_arrival_causally_covered_transmit() -> TestResult {
    let (plan, probe, canary, key, wire) = setup(RuleExpectation::Allow, 2)?;
    let retry_probe = probe_at(&plan, 1)?;
    let seq = probe.sequence();
    let dest = probe.destination_agent_id();
    let mut evaluator = Evaluator::new(&plan);

    let missing_tx = default_window(
        probe,
        dest,
        2,
        0x28,
        [seq * 10 + 1, seq * 10 + 5, seq * 10 + 7],
    )?;
    assert_eq!(
        evaluator.observe_wire(
            &wire,
            &key,
            missing_tx,
            iface(2)?,
            clock(0x28, 150)?,
            packet_ref(0x88, 47)?,
        ),
        Err(EvaluationError::Receipt(
            ReceiptError::MissingTransmitReceipt
        ))
    );

    record_transmit(&mut evaluator, &canary, &key, &wire)?;
    let noncausal = default_window(probe, dest, 2, 0x28, [4, 5, 7])?;
    assert_eq!(
        evaluator.observe_wire(
            &wire,
            &key,
            noncausal,
            iface(2)?,
            clock(0x28, 150)?,
            packet_ref(0x88, 47)?,
        ),
        Err(EvaluationError::Receipt(
            ReceiptError::CausalCoverageMissing
        ))
    );

    // Rejected non-causal arrival must not reserve its controller events
    evaluator.record_window(default_window(
        retry_probe,
        retry_probe.destination_agent_id(),
        retry_probe.destination_interface().ifindex(),
        0x28,
        [4, 25, 27],
    )?)?;
    assert_eq!(healthy_status(&evaluator)?, EvaluationStatus::Inconclusive);
    Ok(())
}

#[test]
fn accepted_arrival_reserves_window_events() -> TestResult {
    let (plan, first, canary, key, wire) = setup(RuleExpectation::Allow, 2)?;
    let second = probe_at(&plan, 1)?;
    let mut evaluator = Evaluator::new(&plan);
    record_transmit(&mut evaluator, &canary, &key, &wire)?;

    let window = default_window(first, first.destination_agent_id(), 2, 0x29, [11, 15, 17])?;
    assert_eq!(
        evaluator.observe_wire(
            &wire,
            &key,
            window,
            first.destination_interface(),
            clock(0x29, 150)?,
            packet_ref(0x88, 48)?,
        )?,
        ObservationDisposition::Accepted
    );

    let conflicting = default_window(second, second.destination_agent_id(), 2, 0x29, [11, 25, 27])?;
    assert_eq!(
        evaluator.record_window(conflicting),
        Err(ReceiptError::ControllerEventReuse { ordinal: 11 })
    );
    Ok(())
}
