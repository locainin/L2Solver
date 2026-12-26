#[path = "relational_ranges.rs"]
pub mod ranges;
#[path = "relational_scenario.rs"]
mod scenario;

use l2_workbench::{
    derivation::CounterWidth,
    protocol::{
        RelationalFalsification, RelationalFitStatus, RelationalLengthField,
        RelationalOperationTemplate, RelationalRecordSample, RelationalSha256CounterXor,
        RelationalTransformCandidate, RelationalTransformPlan, RelationalTransformReport,
        RelationalTransformStatus, apply_relational_transform_rule,
        infer_relational_transform_candidates,
    },
};
use l2solver_fuzz::support::{byte_at, fail, require};
use ranges::candidate_ranges_are_valid;
use scenario::{HeldoutCorruption, Scenario, borrow_samples, make_scenario};

pub fn exercise(input: &[u8]) {
    let Some(scenario) = make_scenario(input) else {
        return;
    };
    let Some(samples) = borrow_samples(&scenario.records) else {
        return;
    };
    let Ok(report) = infer_relational_transform_candidates(&samples, &scenario.plan) else {
        fail();
    };
    check_report(&samples, &scenario.plan, &report);
    if check_known_hypothesis(&scenario, &report) {
        replay_known_hypothesis(&samples, &scenario, &report);
    }
    exercise_tighter_limits(input, &samples, &scenario.plan);
}

fn check_report(
    samples: &[RelationalRecordSample<'_>],
    plan: &RelationalTransformPlan,
    report: &RelationalTransformReport,
) {
    let limits = plan.limits;
    require(report.candidates_examined <= limits.max_candidates);
    require(
        report.candidate_limit_remaining
            == limits
                .max_candidates
                .saturating_sub(report.candidates_examined),
    );
    require(report.candidates.len() <= limits.max_retained_candidates);
    require(report.candidates.len() <= report.candidates_examined);
    let accounted_candidates = report
        .candidates
        .len()
        .saturating_add(report.omitted_candidates);
    let possible_unexamined_omission = usize::from(!report.omitted_candidates_exact);
    require(
        accounted_candidates
            <= report
                .candidates_examined
                .saturating_add(possible_unexamined_omission),
    );
    if report.omitted_candidates_exact {
        require(accounted_candidates <= report.candidates_examined);
    }
    if report.search_exhaustive_within_plan {
        require(report.omitted_candidates_exact);
    } else {
        require(!report.omitted_candidates_exact);
    }
    require(report.locator_candidates_examined <= limits.max_locator_candidates.saturating_mul(2));
    require(report.work_bytes <= limits.max_work_bytes);
    require(report.work_bytes_remaining == limits.max_work_bytes.saturating_sub(report.work_bytes));
    check_session_partition(samples, report);
    for candidate in &report.candidates {
        check_candidate(samples, candidate, report);
    }
}

fn check_session_partition(
    samples: &[RelationalRecordSample<'_>],
    report: &RelationalTransformReport,
) {
    let mut retained_sessions = Vec::new();
    for session in report
        .discovery_sessions
        .iter()
        .chain(&report.heldout_sessions)
    {
        require(!retained_sessions.contains(session));
        retained_sessions.push(session.clone());
        require(
            samples
                .iter()
                .any(|sample| sample.context.session == session.session),
        );
    }
    require(retained_sessions.len() == samples.len());
    for discovery in &report.discovery_sessions {
        require(
            report
                .heldout_sessions
                .iter()
                .all(|heldout| heldout != discovery),
        );
    }
}

fn check_candidate(
    samples: &[RelationalRecordSample<'_>],
    candidate: &RelationalTransformCandidate,
    report: &RelationalTransformReport,
) {
    require(candidate.discovery.checks.len() <= report.discovery_sessions.len());
    require(candidate.heldout.checks.len() <= report.heldout_sessions.len());
    require(
        candidate
            .discovery
            .checks
            .iter()
            .all(|check| report.discovery_sessions.contains(&check.session)),
    );
    require(
        candidate
            .heldout
            .checks
            .iter()
            .all(|check| report.heldout_sessions.contains(&check.session)),
    );
    for check in candidate
        .discovery
        .checks
        .iter()
        .chain(&candidate.heldout.checks)
    {
        let session_input_bytes = samples
            .iter()
            .filter(|sample| sample.context.session == check.session.session)
            .map(|sample| sample.bytes.len())
            .sum::<usize>();
        require(session_input_bytes > 0);
        require(
            check
                .output_length
                .is_none_or(|length| length <= session_input_bytes),
        );
        require(
            check
                .output_sha256
                .as_ref()
                .is_none_or(|digest| digest.len() == 64),
        );
    }
    require(candidate_ranges_are_valid(samples, &candidate.rule));
    require(
        candidate
            .rule
            .seed_locator
            .declared_length
            .is_none_or(|field| {
                field
                    .offset
                    .checked_add(field.width.byte_length())
                    .is_some()
            }),
    );
}

fn check_known_hypothesis(scenario: &Scenario, report: &RelationalTransformReport) -> bool {
    if !report.search_exhaustive_within_plan
        || !report.omitted_candidates_exact
        || report.omitted_candidates > 0
    {
        return false;
    }
    let Some(candidate) = report
        .candidates
        .iter()
        .find(|candidate| matches_expected_rule(candidate, scenario))
    else {
        fail();
    };
    require(candidate.discovery.supported_sessions.len() == report.discovery_sessions.len());
    let expected_status = if scenario.corrupt_session.is_some() {
        RelationalTransformStatus::ContradictedByHeldoutSession
    } else {
        RelationalTransformStatus::HeldoutConstraintsSatisfied
    };
    require(candidate.status == expected_status);
    require(candidate.discovery.status == RelationalFitStatus::ConstraintsSatisfied);
    if scenario.corrupt_session.is_some() {
        let Some(corrupt_session) = scenario.corrupt_session else {
            fail();
        };
        require(candidate.heldout.status == RelationalFitStatus::Contradicted);
        let Some(heldout_check) = candidate.heldout.checks.iter().find(|check| {
            check.session.session == corrupt_session
                && check.status == RelationalFitStatus::Contradicted
        }) else {
            fail();
        };
        match scenario.corruption {
            Some(HeldoutCorruption::DeclaredSeedLength) => {
                let Some(observed_length) = scenario.seed_length.checked_add(1) else {
                    fail();
                };
                require(
                    heldout_check.falsification
                        == Some(RelationalFalsification::SeedLengthMismatch {
                            expected: scenario.seed_length,
                            observed: u64::try_from(observed_length).ok(),
                        }),
                );
            }
            Some(HeldoutCorruption::Payload) => require(heldout_check.falsification.is_some()),
            None => fail(),
        }
    } else {
        require(candidate.heldout.status == RelationalFitStatus::ConstraintsSatisfied);
    }
    true
}

fn replay_known_hypothesis(
    samples: &[RelationalRecordSample<'_>],
    scenario: &Scenario,
    report: &RelationalTransformReport,
) {
    let Some(candidate) = report
        .candidates
        .iter()
        .find(|candidate| matches_expected_rule(candidate, scenario))
    else {
        fail();
    };
    for (session, expected) in &scenario.expected {
        let session_samples = samples
            .iter()
            .filter(|sample| sample.context.session == *session)
            .cloned()
            .collect::<Vec<_>>();
        let result = apply_relational_transform_rule(
            &session_samples,
            &candidate.rule,
            scenario.plan.limits,
            scenario.plan.limits.max_work_bytes,
        );
        if Some(*session) == scenario.corrupt_session {
            require(result.is_err());
            continue;
        }
        let Ok(applied) = result else {
            fail();
        };
        require(applied.bytes.as_slice() == expected.as_slice());
        require(!applied.parser_validation_deferred);
        require(applied.work_bytes <= scenario.plan.limits.max_work_bytes);
        require(applied.session.session == *session);
    }
}

fn matches_expected_rule(candidate: &RelationalTransformCandidate, scenario: &Scenario) -> bool {
    candidate.rule.seed_locator.marker == [scenario.seed_marker]
        && candidate.rule.seed_locator.marker_offset == scenario.seed_marker_offset
        && candidate.rule.seed_locator.value_offset == scenario.seed_value_offset
        && candidate.rule.seed_locator.value_length == Some(scenario.seed_length)
        && declared_length_matches(
            candidate.rule.seed_locator.declared_length,
            scenario.seed_length_field,
        )
        && candidate.rule.payload_locator.marker == [scenario.payload_marker]
        && candidate.rule.payload_locator.marker_offset == scenario.payload_marker_offset
        && candidate.rule.payload_locator.value_offset
            == scenario.payload_marker_offset.saturating_add(1)
        && operation_matches(candidate, scenario.operation)
}

fn operation_matches(
    candidate: &RelationalTransformCandidate,
    expected: RelationalSha256CounterXor,
) -> bool {
    matches!(
        candidate.rule.operation,
        RelationalOperationTemplate::Sha256CounterXor(actual) if actual == expected
    )
}

fn declared_length_matches(
    actual: Option<RelationalLengthField>,
    expected: RelationalLengthField,
) -> bool {
    actual.is_some_and(|actual| {
        actual.offset == expected.offset
            && actual.width == expected.width
            && (actual.width == CounterWidth::OneByte || actual.byte_order == expected.byte_order)
    })
}

fn exercise_tighter_limits(
    input: &[u8],
    samples: &[RelationalRecordSample<'_>],
    plan: &RelationalTransformPlan,
) {
    let mut constrained = plan.clone();
    constrained.limits.max_locator_candidates = usize::from(byte_at(input, 12) % 16) + 1;
    constrained.limits.max_candidates = usize::from(byte_at(input, 13) % 24) + 1;
    constrained.limits.max_retained_candidates = usize::from(byte_at(input, 14) % 8) + 1;
    constrained.limits.max_work_bytes = usize::from(byte_at(input, 15)) % 4096 + 1;
    let Ok(report) = infer_relational_transform_candidates(samples, &constrained) else {
        return;
    };
    check_report(samples, &constrained, &report);
}
