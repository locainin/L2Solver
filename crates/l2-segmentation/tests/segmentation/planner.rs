use std::collections::BTreeSet;

use l2_canary::Canary;
use l2_segmentation::{
    AgentId, DirectedRule, MAX_ATTEMPTS_PER_RULE, MIN_ATTEMPTS_PER_RULE, Plan, PlanError,
    RuleExpectation, SegmentId, plan,
};

use super::support::{
    RUN, TestResult, agent, input_with_rule, key_for, plan_input, plan_with_rule, probe_at,
};

#[test]
fn rules_probes_stable_order() -> TestResult {
    let first = plan_input(
        RUN,
        &[2, 1],
        &[(2, 2, 2), (1, 1, 1), (4, 2, 4), (3, 1, 3)],
        &[
            (2, 1, RuleExpectation::Allow, 2),
            (1, 2, RuleExpectation::Deny, 2),
        ],
    )?;
    let second = plan_input(
        RUN,
        &[1, 2],
        &[(3, 1, 3), (4, 2, 4), (1, 1, 1), (2, 2, 2)],
        &[
            (1, 2, RuleExpectation::Deny, 2),
            (2, 1, RuleExpectation::Allow, 2),
        ],
    )?;

    let first_plan = plan(&first)?;
    assert_eq!(first_plan, plan(&second)?);
    assert_eq!(
        (first_plan.rules().len(), first_plan.probes().len()),
        (2, 16)
    );
    let sequences = first_plan
        .probes()
        .iter()
        .map(|probe| probe.canary().map(Canary::sequence))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(sequences, (1_u64..=16).collect::<Vec<_>>());
    Ok(())
}

#[test]
fn directions_are_explicit_and_independent() -> TestResult {
    let forward = plan_with_rule(RuleExpectation::Deny, 1)?;
    assert_eq!((forward.rules().len(), forward.probes().len()), (1, 1));
    let probe = probe_at(&forward, 0)?;
    assert_eq!(
        (probe.source_segment(), probe.destination_segment()),
        (SegmentId::new(1), SegmentId::new(2))
    );

    let mut input = input_with_rule(RuleExpectation::Deny, 1)?;
    input.rules.push(DirectedRule::new(
        SegmentId::new(2),
        SegmentId::new(1),
        RuleExpectation::Allow,
        1,
    ));
    let both = plan(&input)?;
    assert_eq!((both.rules().len(), both.probes().len()), (2, 2));
    let directions: Vec<_> = both
        .probes()
        .iter()
        .map(|p| (p.source_segment(), p.destination_segment()))
        .collect();
    assert_eq!(
        directions,
        [
            (SegmentId::new(1), SegmentId::new(2)),
            (SegmentId::new(2), SegmentId::new(1))
        ]
    );
    Ok(())
}

#[test]
fn probes_have_unique_encodable_canaries() -> TestResult {
    let mut input = input_with_rule(RuleExpectation::Allow, 4)?;
    input.agents.push(agent(3, 1)?);
    let planned = plan(&input)?;
    let mut canaries = Vec::new();

    for (idx, probe) in planned.probes().iter().enumerate() {
        let canary = probe.canary()?;
        assert_eq!(canary.run_id().into_bytes(), RUN);
        assert_eq!(
            l2_canary::encode(&canary, &key_for(&canary)?)?.len(),
            l2_canary::WIRE_LEN
        );
        assert_eq!(probe.attempt(), u8::try_from(idx % 4 + 1)?);
        assert!(canaries.iter().all(|prev: &Canary| prev != &canary));
        canaries.push(canary);
    }
    assert_eq!(canaries.len(), 8);
    let mut expected_nonce = [0_u8; 16];
    expected_nonce[..8].copy_from_slice(&1_u64.to_be_bytes());
    expected_nonce[8..].copy_from_slice(b"l2seg-v1");
    assert_eq!(probe_at(&planned, 0)?.nonce(), expected_nonce);
    Ok(())
}

#[test]
fn same_segment_plans_distinct_pairs_and_rejects_underpopulated() -> TestResult {
    let segment = SegmentId::new(7);
    let input = plan_input(
        RUN,
        &[7],
        &[(1, 7, 1), (2, 7, 2), (3, 7, 3)],
        &[(7, 7, RuleExpectation::Allow, 2)],
    )?;
    let planned = plan(&input)?;
    let pairs: BTreeSet<_> = planned
        .probes()
        .iter()
        .map(|p| (p.source_agent_id(), p.destination_agent_id()))
        .collect();
    let mut expected = BTreeSet::new();
    for s in 1_u8..=3 {
        for d in 1_u8..=3 {
            if s != d {
                expected.insert((AgentId::new([s; 16])?, AgentId::new([d; 16])?));
            }
        }
    }
    assert_eq!(planned.probes().len(), 3 * 2 * 2);
    assert_eq!(pairs, expected);
    assert!(
        planned
            .probes()
            .iter()
            .all(|p| p.source_agent_id() != p.destination_agent_id())
    );

    // Zero and one-agent segments are explicitly not applicable
    for agents in [&[][..], &[(1, 7, 1)][..]] {
        let input = plan_input(RUN, &[7], agents, &[(7, 7, RuleExpectation::Deny, 1)])?;
        assert_eq!(
            plan(&input),
            Err(PlanError::NoDistinctAgentPairs { segment })
        );
    }
    Ok(())
}

#[test]
fn try_from_and_plan_method_preserve_deterministic_sorting() -> TestResult {
    let input = plan_input(
        RUN,
        &[3, 1, 2],
        &[(0x20, 2, 20), (0x12, 1, 12), (0x10, 1, 10), (0x30, 3, 30)],
        &[
            (2, 3, RuleExpectation::Allow, 1),
            (1, 2, RuleExpectation::Deny, 1),
            (1, 3, RuleExpectation::Allow, 1),
        ],
    )?;

    let from_fn = plan(&input)?;
    let from_try = Plan::try_from(&input)?;
    let from_method = input.plan()?;
    assert_eq!(from_fn, from_try);
    assert_eq!(from_fn, from_method);

    // Agents sort by segment first and agent identity second
    let agent_order: Vec<_> = from_try
        .agents()
        .iter()
        .map(|entry| (entry.segment().get(), entry.id().bytes()))
        .collect();
    assert_eq!(
        agent_order,
        [
            (1, [0x10; 16]),
            (1, [0x12; 16]),
            (2, [0x20; 16]),
            (3, [0x30; 16]),
        ]
    );
    let rule_order: Vec<_> = from_try
        .rules()
        .iter()
        .map(|rule| (rule.source().get(), rule.destination().get()))
        .collect();
    assert_eq!(rule_order, [(1, 2), (1, 3), (2, 3)]);
    Ok(())
}

#[test]
fn planner_rejects_duplicate_and_unknown_references() -> TestResult {
    let dup_segment = plan_input(RUN, &[2, 1, 2], &[], &[])?;
    assert_eq!(
        Plan::try_from(&dup_segment),
        Err(PlanError::DuplicateSegment {
            segment: SegmentId::new(2),
        })
    );

    let unknown_agent_seg = plan_input(RUN, &[1], &[(5, 9, 5)], &[])?;
    assert_eq!(
        plan(&unknown_agent_seg),
        Err(PlanError::UnknownAgentSegment {
            agent: AgentId::new([5; 16])?,
            segment: SegmentId::new(9),
        })
    );

    // Duplicate agent identity is rejected both within one segment and across segments
    for agents in [&[(4, 1, 4), (4, 1, 5)][..], &[(4, 1, 4), (4, 2, 5)][..]] {
        let dup_agent = plan_input(RUN, &[1, 2], agents, &[])?;
        assert_eq!(
            plan(&dup_agent),
            Err(PlanError::DuplicateAgent {
                agent: AgentId::new([4; 16])?,
            })
        );
    }

    let unknown_src = plan_input(
        RUN,
        &[2],
        &[(2, 2, 2)],
        &[(9, 2, RuleExpectation::Allow, 1)],
    )?;
    assert_eq!(
        plan(&unknown_src),
        Err(PlanError::UnknownSourceSegment {
            segment: SegmentId::new(9),
        })
    );

    let unknown_dst = plan_input(
        RUN,
        &[1],
        &[(1, 1, 1)],
        &[(1, 9, RuleExpectation::Allow, 1)],
    )?;
    assert_eq!(
        plan(&unknown_dst),
        Err(PlanError::UnknownDestinationSegment {
            segment: SegmentId::new(9),
        })
    );

    // Duplicate directed rules are rejected regardless of expectation
    for second_expectation in [RuleExpectation::Deny, RuleExpectation::Allow] {
        let dup_rule = plan_input(
            RUN,
            &[1, 2],
            &[(1, 1, 1), (2, 2, 2)],
            &[
                (1, 2, RuleExpectation::Deny, 1),
                (1, 2, second_expectation, 2),
            ],
        )?;
        assert_eq!(
            plan(&dup_rule),
            Err(PlanError::DuplicateRule {
                source: SegmentId::new(1),
                destination: SegmentId::new(2),
            })
        );
    }
    Ok(())
}

#[test]
fn planner_enforces_attempts_bounds() -> TestResult {
    // Attempts range is inclusive at both ends
    for valid_attempts in [MIN_ATTEMPTS_PER_RULE, MAX_ATTEMPTS_PER_RULE] {
        let valid = input_with_rule(RuleExpectation::Allow, valid_attempts)?;
        assert_eq!(plan(&valid)?.probes().len(), usize::from(valid_attempts));
    }
    for invalid_attempts in [0, MAX_ATTEMPTS_PER_RULE + 1] {
        let invalid = input_with_rule(RuleExpectation::Allow, invalid_attempts)?;
        assert_eq!(
            plan(&invalid),
            Err(PlanError::AttemptsOutOfRange {
                source: SegmentId::new(1),
                destination: SegmentId::new(2),
                attempts: invalid_attempts,
                minimum: MIN_ATTEMPTS_PER_RULE,
                maximum: MAX_ATTEMPTS_PER_RULE,
            })
        );
    }
    Ok(())
}
