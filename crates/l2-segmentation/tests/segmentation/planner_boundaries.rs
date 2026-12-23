use l2_segmentation::{
    DirectedRule, MAX_AGENTS, MAX_ATTEMPTS_PER_RULE, MAX_DIRECTED_RULES, MAX_PROBES, MAX_SEGMENTS,
    PlanError, PlanInput, RuleExpectation, SegmentId, plan,
};

use super::support::{TestResult, agent, plan_input};

#[test]
fn planner_accepts_collection_probe_boundary() -> TestResult {
    let mut segments = PlanInput::for_replay([1; 16])?;
    for value in 0..MAX_SEGMENTS {
        segments.segments.push(SegmentId::new(u8::try_from(value)?));
    }
    assert!(plan(&segments).is_ok());

    let mut agents = PlanInput::for_replay([2; 16])?;
    agents.segments.push(SegmentId::new(1));
    for value in 0..MAX_AGENTS {
        agents.agents.push(agent(u8::try_from(value + 1)?, 1)?);
    }
    assert!(plan(&agents).is_ok());

    let mut maximum = PlanInput::for_replay([3; 16])?;
    for value in 0..MAX_SEGMENTS {
        let value = u8::try_from(value)?;
        maximum.segments.push(SegmentId::new(value));
        maximum.agents.push(agent(value + 1, value)?);
    }
    let mut extra = 0;
    for s in 0..MAX_SEGMENTS {
        for d in 0..MAX_SEGMENTS {
            if s == d {
                continue;
            }
            let attempts = if extra < MAX_SEGMENTS {
                extra += 1;
                2
            } else {
                1
            };
            maximum.rules.push(DirectedRule::new(
                SegmentId::new(u8::try_from(s)?),
                SegmentId::new(u8::try_from(d)?),
                RuleExpectation::Allow,
                attempts,
            ));
        }
    }
    assert_eq!(maximum.rules.len(), MAX_SEGMENTS * (MAX_SEGMENTS - 1));
    assert_eq!(plan(&maximum)?.probes().len(), MAX_PROBES);
    Ok(())
}

#[test]
fn same_segment_pair_counts_and_probe_limits() -> TestResult {
    let two = plan_input(
        [0x31; 16],
        &[7],
        &[(1, 7, 1), (2, 7, 2)],
        &[(7, 7, RuleExpectation::Deny, 1)],
    )?;
    assert_eq!(plan(&two)?.probes().len(), 2);

    let mut full = PlanInput::for_replay([0x32; 16])?;
    full.segments.push(SegmentId::new(7));
    for value in 0..MAX_AGENTS {
        full.agents.push(agent(u8::try_from(value + 1)?, 7)?);
    }
    full.rules.push(DirectedRule::new(
        SegmentId::new(7),
        SegmentId::new(7),
        RuleExpectation::Deny,
        1,
    ));
    assert_eq!(plan(&full)?.probes().len(), MAX_AGENTS * (MAX_AGENTS - 1));

    full.rules = vec![DirectedRule::new(
        SegmentId::new(7),
        SegmentId::new(7),
        RuleExpectation::Deny,
        2,
    )];
    assert_eq!(
        plan(&full),
        Err(PlanError::ProbeLimitExceeded {
            count: MAX_AGENTS * (MAX_AGENTS - 1) * 2,
            maximum: MAX_PROBES,
        })
    );
    Ok(())
}

#[test]
fn planner_rejects_probe_count_overflow_and_empty_rule_sides() -> TestResult {
    let mut overflow = PlanInput::for_replay([4; 16])?;
    overflow
        .segments
        .extend([SegmentId::new(1), SegmentId::new(2)]);
    for value in 0_u8..64 {
        overflow
            .agents
            .push(agent(value + 1, if value < 32 { 1 } else { 2 })?);
    }
    overflow.rules.push(DirectedRule::new(
        SegmentId::new(1),
        SegmentId::new(2),
        RuleExpectation::Allow,
        MAX_ATTEMPTS_PER_RULE,
    ));
    assert!(matches!(
        plan(&overflow),
        Err(PlanError::ProbeLimitExceeded { count: 8_192, maximum }) if maximum == MAX_PROBES
    ));

    for (run, agents, expected) in [
        (
            [5; 16],
            &[(1, 2, 1)][..],
            PlanError::NoSourceAgents {
                source: SegmentId::new(1),
                destination: SegmentId::new(2),
            },
        ),
        (
            [6; 16],
            &[(1, 1, 1)][..],
            PlanError::NoDestinationAgents {
                source: SegmentId::new(1),
                destination: SegmentId::new(2),
            },
        ),
    ] {
        let input = plan_input(run, &[1, 2], agents, &[(1, 2, RuleExpectation::Deny, 1)])?;
        assert_eq!(plan(&input), Err(expected));
    }
    Ok(())
}

#[test]
fn planner_rejects_collection_limits_before_content_validation() -> TestResult {
    let mut too_many_rules = PlanInput::for_replay([7; 16])?;
    too_many_rules.rules.resize(
        MAX_DIRECTED_RULES + 1,
        DirectedRule::new(
            SegmentId::new(99),
            SegmentId::new(100),
            RuleExpectation::Deny,
            0,
        ),
    );
    assert_eq!(
        plan(&too_many_rules),
        Err(PlanError::RuleLimitExceeded {
            count: MAX_DIRECTED_RULES + 1,
            maximum: MAX_DIRECTED_RULES,
        })
    );

    let mut too_many_segments = PlanInput::for_replay([8; 16])?;
    too_many_segments
        .segments
        .resize(MAX_SEGMENTS + 1, SegmentId::new(1));
    assert_eq!(
        plan(&too_many_segments),
        Err(PlanError::SegmentLimitExceeded {
            count: MAX_SEGMENTS + 1,
            maximum: MAX_SEGMENTS,
        })
    );

    let mut too_many_agents = PlanInput::for_replay([9; 16])?;
    too_many_agents.agents.resize(MAX_AGENTS + 1, agent(1, 99)?);
    assert_eq!(
        plan(&too_many_agents),
        Err(PlanError::AgentLimitExceeded {
            count: MAX_AGENTS + 1,
            maximum: MAX_AGENTS,
        })
    );
    Ok(())
}
