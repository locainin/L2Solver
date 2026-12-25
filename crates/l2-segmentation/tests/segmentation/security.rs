use l2_canary::{AgentId, Canary, CanaryIdentity, RunId};
use l2_segmentation::{
    Evaluator, ObservationDisposition, ObservationRejection, PlanError, PlanInput, RuleExpectation,
    SegmentId, plan,
};

use super::support::{
    RUN, TestResult, agent, input_with_rule, key_for, observation_claim, observe, packet_ref,
    plan_input, plan_with_rule, probe_at, record_transmit,
};

#[test]
fn wire_canary_verified_and_tampered_rejected() -> TestResult {
    let planned = plan_with_rule(RuleExpectation::Allow, 1)?;
    let canary = probe_at(&planned, 0)?.canary()?;
    let key = key_for(&canary)?;
    let wire = l2_canary::encode(&canary, &key)?;
    let mut evaluator = Evaluator::new(&planned);
    record_transmit(&mut evaluator, &canary, &key, &wire)?;
    let (window, interface, observed_at) = observation_claim(&canary)?;

    assert_eq!(
        evaluator.observe_wire(
            &wire,
            &key,
            window,
            interface,
            observed_at,
            packet_ref(0x88, 80)?
        )?,
        ObservationDisposition::Accepted
    );
    let mut tampered = wire;
    tampered[0] ^= 1;
    assert!(
        Evaluator::new(&planned)
            .observe_wire(
                &tampered,
                &key,
                window,
                interface,
                observed_at,
                packet_ref(0x88, 83)?
            )
            .is_err()
    );
    Ok(())
}

#[test]
fn mismatched_canary_fields_are_ignored() -> TestResult {
    let input = plan_input(
        RUN,
        &[1, 2, 3, 4],
        &[(1, 1, 1), (2, 2, 2), (3, 3, 3), (4, 4, 4)],
        &[
            (1, 2, RuleExpectation::Allow, 1),
            (3, 4, RuleExpectation::Allow, 1),
        ],
    )?;
    let planned = plan(&input)?;
    let (first, second) = (
        probe_at(&planned, 0)?.canary()?,
        probe_at(&planned, 1)?.canary()?,
    );
    let mut bad_nonce = first.nonce();
    bad_nonce[0] ^= 1;
    let mut bad_run = first.run_id().into_bytes();
    bad_run[0] ^= 1;
    let with_id = |run, src, dst| -> TestResult<Canary> {
        Ok(Canary::new(
            CanaryIdentity::new(run, src, dst)?,
            first.sequence(),
            first.nonce(),
        )?)
    };

    let cases = [
        (
            Canary::new(first.identity(), first.sequence(), bad_nonce)?,
            ObservationRejection::WrongNonce,
        ),
        (
            with_id(
                RunId::from_recorded(bad_run)?,
                first.source_agent_id(),
                first.destination_agent_id(),
            )?,
            ObservationRejection::WrongRun,
        ),
        (
            with_id(
                first.run_id(),
                AgentId::new([0xa1; 16])?,
                first.destination_agent_id(),
            )?,
            ObservationRejection::WrongSource,
        ),
        (
            with_id(
                first.run_id(),
                first.source_agent_id(),
                AgentId::new([0xb2; 16])?,
            )?,
            ObservationRejection::WrongDestination,
        ),
        (
            with_id(
                first.run_id(),
                first.source_agent_id(),
                second.destination_agent_id(),
            )?,
            ObservationRejection::WrongDirection,
        ),
        (
            Canary::new(first.identity(), 99, first.nonce())?,
            ObservationRejection::WrongSequence,
        ),
    ];
    for (idx, (altered, expected)) in cases.into_iter().enumerate() {
        let mut evaluator = Evaluator::new(&planned);
        assert_eq!(
            observe(&mut evaluator, &altered, 81 + u64::try_from(idx)?)?,
            ObservationDisposition::Ignored(expected)
        );
    }
    Ok(())
}

#[test]
fn reverse_direction_canary_classifies_as_wrong_direction() -> TestResult {
    let planned = plan_with_rule(RuleExpectation::Allow, 1)?;
    let forward = probe_at(&planned, 0)?.canary()?;
    let reverse = Canary::new(
        CanaryIdentity::new(
            forward.run_id(),
            forward.destination_agent_id(),
            forward.source_agent_id(),
        )?,
        forward.sequence(),
        forward.nonce(),
    )?;
    let mut evaluator = Evaluator::new(&planned);
    assert_eq!(
        observe(&mut evaluator, &reverse, 90)?,
        ObservationDisposition::Ignored(ObservationRejection::WrongDirection)
    );
    Ok(())
}

#[test]
fn planner_enforces_resource_bounds() -> TestResult {
    assert!(agent(0, 1).is_err());

    let mut too_many_segments = PlanInput::for_replay(RUN)?;
    too_many_segments
        .segments
        .extend((0_u8..=64).map(SegmentId::new));
    assert!(matches!(
        plan(&too_many_segments),
        Err(PlanError::SegmentLimitExceeded { .. })
    ));

    let mut too_many_agents = PlanInput::for_replay(RUN)?;
    for value in 1_u8..=65 {
        too_many_agents.agents.push(agent(value, 1)?);
    }
    assert!(matches!(
        plan(&too_many_agents),
        Err(PlanError::AgentLimitExceeded { .. })
    ));

    assert!(matches!(
        plan(&input_with_rule(RuleExpectation::Allow, 0)?),
        Err(PlanError::AttemptsOutOfRange { .. })
    ));
    Ok(())
}
