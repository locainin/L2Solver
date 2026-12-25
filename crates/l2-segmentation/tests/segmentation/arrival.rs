use l2_canary::{AgentId, Canary, SessionKey, UnverifiedCanary, encode, verify};
use l2_segmentation::{
    CanaryArrivalReceipt, EvaluationError, EvaluationStatus, Evaluator, ObservationDisposition,
    ObservationRejection, Plan, Probe, ReceiptError, RuleExpectation,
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

#[test]
fn arrival_receipt_bounds() -> TestResult {
    let (_plan, probe, canary, key, wire) = setup(RuleExpectation::Allow, 1)?;
    let verified = verify(UnverifiedCanary::new(&wire), &key)?;
    let dest = probe.destination_agent_id();
    let pkt = packet_ref(0x88, 60)?;

    // Run ID or sequence mismatch between window and verified canary fails scope check
    let wrong_run = [0x99; 16];
    let wrong_run_win = win_receipt(
        wrong_run,
        1,
        dest,
        iface(2)?,
        win_timing(wrong_run, 1, 0x2a, (100, 200), [11, 15, 17])?,
        (0, true),
    )?;
    assert_eq!(
        CanaryArrivalReceipt::from_verified(
            verified,
            wrong_run_win,
            iface(2)?,
            clock(0x2a, 150)?,
            pkt
        ),
        Err(ReceiptError::ObservationScopeMismatch)
    );
    let wrong_seq_win = win_receipt(
        RUN,
        2,
        dest,
        iface(2)?,
        win_timing(RUN, 2, 0x2a, (100, 200), [21, 25, 27])?,
        (0, true),
    )?;
    assert_eq!(
        CanaryArrivalReceipt::from_verified(
            verified,
            wrong_seq_win,
            iface(2)?,
            clock(0x2a, 150)?,
            pkt
        ),
        Err(ReceiptError::ObservationScopeMismatch)
    );

    // Direct constructor rejects wrong receiver and stamps outside [armed, closed]
    let wrong_rx_win = default_window(probe, probe.source_agent_id(), 2, 0x2a, [11, 15, 17])?;
    assert_eq!(
        CanaryArrivalReceipt::from_verified(
            verified,
            wrong_rx_win,
            iface(2)?,
            clock(0x2a, 150)?,
            pkt
        ),
        Err(ReceiptError::WrongReceiver)
    );

    let window = default_window(probe, dest, 2, 0x2a, [11, 15, 17])?;
    for outside_ticks in [99, 201] {
        assert_eq!(
            CanaryArrivalReceipt::from_verified(
                verified,
                window,
                iface(2)?,
                clock(0x2a, outside_ticks)?,
                pkt,
            ),
            Err(ReceiptError::ObservationOutsideWindow)
        );
    }

    // Inclusive local bounds succeed and preserve every accessor
    for boundary_ticks in [100, 200] {
        let stamp = clock(0x2a, boundary_ticks)?;
        let receipt = CanaryArrivalReceipt::from_verified(verified, window, iface(2)?, stamp, pkt)?;
        assert_eq!(receipt.canary(), canary);
        assert_eq!(receipt.receiver(), dest);
        assert_eq!(receipt.window(), window);
        assert_eq!(receipt.observed_interface(), iface(2)?);
        assert_eq!(receipt.observed_at(), stamp);
        assert_eq!(receipt.evidence_packet(), pkt);
        assert_eq!(receipt.wire_sha256(), verified.wire_sha256());
    }
    Ok(())
}

#[test]
fn observe_wire_rejections() -> TestResult {
    let (plan, first, canary, key, wire) = setup(RuleExpectation::Allow, 2)?;
    let second = probe_at(&plan, 1)?;
    let dest = first.destination_agent_id();
    let mut evaluator = Evaluator::new(&plan);
    record_transmit(&mut evaluator, &canary, &key, &wire)?;

    // Window for sequence 2 cannot back an arrival for sequence 1
    let wrong_seq_win = default_window(second, dest, 2, 0x2b, [11, 15, 17])?;
    assert_eq!(
        evaluator.observe_wire(
            &wire,
            &key,
            wrong_seq_win,
            iface(2)?,
            clock(0x2b, 150)?,
            packet_ref(0x88, 61)?,
        ),
        Err(EvaluationError::Receipt(
            ReceiptError::ObservationScopeMismatch
        ))
    );

    // Pre-recorded window conflicts with a different window supplied during observe_wire
    let recorded_win = default_window(first, dest, 2, 0x2b, [11, 15, 17])?;
    evaluator.record_window(recorded_win)?;
    let altered_win = default_window(first, dest, 2, 0x2b, [11, 16, 17])?;
    assert_eq!(
        evaluator.observe_wire(
            &wire,
            &key,
            altered_win,
            iface(2)?,
            clock(0x2b, 150)?,
            packet_ref(0x88, 62)?,
        ),
        Err(EvaluationError::Receipt(ReceiptError::ConflictingReceipt))
    );
    assert_eq!(healthy_status(&evaluator)?, EvaluationStatus::Inconclusive);
    Ok(())
}

#[test]
fn duplicate_wire_returns_duplicate_before_window_conflict() -> TestResult {
    let (plan, first, canary, key, wire) = setup(RuleExpectation::Allow, 1)?;
    let dest = first.destination_agent_id();
    let mut evaluator = Evaluator::new(&plan);
    record_transmit(&mut evaluator, &canary, &key, &wire)?;

    let initial_window = default_window(first, dest, 2, 0x2c, [11, 15, 17])?;
    assert_eq!(
        evaluator.observe_wire(
            &wire,
            &key,
            initial_window,
            iface(2)?,
            clock(0x2c, 150)?,
            packet_ref(0x88, 70)?,
        )?,
        ObservationDisposition::Accepted
    );

    // A duplicate arrival observed in a causal conflicting or non-causal window stays Duplicate
    for events in [[11, 16, 17], [21, 25, 27]] {
        let conflicting_window = default_window(first, dest, 2, 0x2c, events)?;
        assert_eq!(
            evaluator.observe_wire(
                &wire,
                &key,
                conflicting_window,
                iface(2)?,
                clock(0x2c, 150)?,
                packet_ref(0x88, 71)?,
            )?,
            ObservationDisposition::Ignored(ObservationRejection::Duplicate)
        );
    }
    Ok(())
}
