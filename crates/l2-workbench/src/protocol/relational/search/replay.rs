mod failure;
mod locate;
mod prefix;
mod transform;

pub(super) use locate::{
    LocatedPayload, saved_output_inputs, saved_output_validation_record_bytes,
};
pub(super) use prefix::{
    PrefixAdmission, PrefixPreparation, PrefixProbeMessage, PrefixProbeOutput,
    PreparedPrefixDiscovery, ReadyPrefixDiscovery, prepare_candidate_prefix,
    transform_prepared_prefix,
};
pub(super) use transform::transform_work_estimate;

use super::super::model::{
    RelationalAppliedOutput, RelationalFalsification, RelationalFit, RelationalFitStatus,
    RelationalOutputMapping, RelationalParserScope, RelationalRecordSample, RelationalSessionCheck,
    RelationalTransformError, RelationalTransformLimits, RelationalTransformRule,
    RelationalTransformStatus,
};
#[cfg(test)]
use super::super::model::{
    RelationalByteRangeLocator, RelationalCoordinateBasis, RelationalCounterReset,
    RelationalLengthField, RelationalOperationTemplate, RelationalSha256CounterXor,
};
#[cfg(test)]
use super::input::group_sessions;
use super::input::{SelectorIndex, SessionGroup};
#[cfg(test)]
use crate::derivation::{self, CounterWidth};
use crate::sha256;
use locate::{
    SessionTransformInputs, one_session_group, payload_sample_ids, prepare_session_inputs,
    replay_payloads, replay_seed, reserve_exact, validate_replay_limits, validate_rule_coordinates,
};
use transform::{
    TransformOutput, applied_output, apply_transform, captured_session_output,
    payload_output_mappings, transformed_bytes, validate_output_coverage, validate_session_output,
};

#[cfg(test)]
#[path = "../../../../tests/protocol/relational/search/replay.rs"]
mod prefix_work_tests;

/// Replay one frozen relational rule against exactly one session and retain its output
///
/// This uses the same byte locators, counter-XOR implementation, resource checks, and
/// structural parser as candidate discovery. The caller must supply the session's own
/// seed-bearing and payload messages; no discovery-session seed is stored in the rule
///
/// # Errors
/// Returns an error when the session does not satisfy the frozen rule or the work limit
/// prevents a complete replay
pub fn apply_relational_transform_rule(
    samples: &[RelationalRecordSample<'_>],
    rule: &RelationalTransformRule,
    limits: RelationalTransformLimits,
    work_limit: usize,
) -> Result<RelationalAppliedOutput, RelationalTransformError> {
    validate_replay_limits(limits)?;
    validate_rule_coordinates(rule)?;
    let group = one_session_group(samples, limits)?;
    let seed = replay_seed(samples, &group, rule, limits)?;
    let payloads = replay_payloads(samples, &group, rule, limits, &seed)?;
    let work_estimate = transform_work_estimate(
        &payloads,
        seed.bytes.len(),
        rule.operation.sha256_counter_xor().counter_width,
        rule.counter_reset,
    )
    .ok_or_else(|| {
        RelationalTransformError::RuleContradicted("transform work estimate overflowed".to_owned())
    })?;
    if work_estimate > work_limit {
        return Err(RelationalTransformError::RuleWorkLimit);
    }
    let transformed = apply_transform(
        &payloads,
        seed.bytes,
        rule.operation,
        rule.counter_reset,
        limits.max_total_bytes,
        work_limit,
    )?;
    let (bytes, work_bytes) = transformed_bytes(transformed)?;
    applied_output(group, seed.sample, &payloads, bytes, rule, work_bytes)
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum SplitHashMode {
    Always,
    DeferUntilSupported,
}

#[expect(
    clippy::too_many_arguments,
    reason = "evaluate one split with explicit limits and deferred-hash policy"
)]
pub(super) fn evaluate_split(
    samples: &[RelationalRecordSample<'_>],
    groups: &[SessionGroup],
    indexes: Option<&[SelectorIndex]>,
    rule: &RelationalTransformRule,
    limits: RelationalTransformLimits,
    work_bytes: &mut usize,
    capture_outputs: bool,
    hash_mode: SplitHashMode,
) -> Result<EvaluatedSplit, RelationalTransformError> {
    let mut checks = Vec::new();
    reserve_exact(&mut checks, groups.len())?;
    let mut outputs = Vec::new();
    if capture_outputs {
        reserve_exact(&mut outputs, groups.len())?;
    }
    let mut any_supported = hash_mode == SplitHashMode::Always;
    let mut deferred_hashes: Vec<(usize, Vec<u8>)> = Vec::new();
    for (group_index, group) in groups.iter().enumerate() {
        let context = SessionCheckContext {
            samples,
            index: indexes.and_then(|items| items.get(group_index)),
            rule,
            limits,
            work_remaining: limits.max_work_bytes.saturating_sub(*work_bytes),
            capture_output: capture_outputs,
            defer_rejected_hash: !any_supported,
        };
        let evaluated = check_session(group, context, work_bytes)?;
        let is_supported = matches!(
            evaluated.check.status,
            RelationalFitStatus::ConstraintsSatisfied
                | RelationalFitStatus::TransformConstraintsSatisfied
        );
        let check_index = checks.len();
        checks.push(evaluated.check);
        if let Some(output) = evaluated.output {
            outputs.push(output);
        }
        if is_supported {
            if !any_supported {
                any_supported = true;
                for (index, bytes) in std::mem::take(&mut deferred_hashes) {
                    if let Some(check) = checks.get_mut(index) {
                        check.output_sha256 = Some(sha256(&bytes));
                    }
                }
            }
        } else if let Some(bytes) = evaluated.deferred_hash_output {
            reserve_exact(&mut deferred_hashes, 1)?;
            deferred_hashes.push((check_index, bytes));
        }
    }
    Ok(EvaluatedSplit {
        fit: fit_from_checks(checks),
        outputs,
    })
}

pub(super) struct EvaluatedSplit {
    pub(super) fit: RelationalFit,
    pub(super) outputs: Vec<RelationalAppliedOutput>,
}

struct EvaluatedSessionCheck {
    check: RelationalSessionCheck,
    output: Option<RelationalAppliedOutput>,
    deferred_hash_output: Option<Vec<u8>>,
}

#[derive(Clone, Copy)]
struct SessionCheckContext<'a, 'bytes> {
    samples: &'a [RelationalRecordSample<'bytes>],
    index: Option<&'a SelectorIndex>,
    rule: &'a RelationalTransformRule,
    limits: RelationalTransformLimits,
    work_remaining: usize,
    capture_output: bool,
    defer_rejected_hash: bool,
}

fn check_session(
    group: &SessionGroup,
    context: SessionCheckContext<'_, '_>,
    work_bytes: &mut usize,
) -> Result<EvaluatedSessionCheck, RelationalTransformError> {
    let inputs = match prepare_session_inputs(
        context.samples,
        group,
        context.index,
        context.rule,
        context.limits,
    )? {
        Ok(inputs) => inputs,
        Err(check) => {
            return Ok(EvaluatedSessionCheck {
                check,
                output: None,
                deferred_hash_output: None,
            });
        }
    };
    let Some(estimate) = transform_work_estimate(
        &inputs.payloads,
        inputs.seed.bytes.len(),
        context.rule.operation.sha256_counter_xor().counter_width,
        context.rule.counter_reset,
    ) else {
        return Ok(EvaluatedSessionCheck {
            check: failed_check(
                group,
                Some(inputs.seed.sample),
                payload_sample_ids(&inputs.payloads)?,
                RelationalFalsification::TransformFailed {
                    reason: "transform work estimate overflowed".to_owned(),
                },
            ),
            output: None,
            deferred_hash_output: None,
        });
    };
    if estimate > context.work_remaining {
        return Ok(EvaluatedSessionCheck {
            check: unresolved_check(
                group,
                Some(inputs.seed.sample),
                payload_sample_ids(&inputs.payloads)?,
            ),
            output: None,
            deferred_hash_output: None,
        });
    }
    let transformed = apply_transform(
        &inputs.payloads,
        inputs.seed.bytes,
        context.rule.operation,
        context.rule.counter_reset,
        context.limits.max_total_bytes,
        context.work_remaining,
    )?;
    *work_bytes = work_bytes.checked_add(transformed.work_bytes).ok_or(
        RelationalTransformError::InvalidPlan("relational work accounting overflowed"),
    )?;
    let output_mappings = if context.capture_output {
        Some(payload_output_mappings(&inputs.payloads)?)
    } else {
        None
    };
    check_transformed_session(
        group,
        inputs,
        context.rule,
        transformed,
        output_mappings,
        context.defer_rejected_hash,
    )
}

fn check_transformed_session(
    group: &SessionGroup,
    inputs: SessionTransformInputs<'_>,
    rule: &RelationalTransformRule,
    transformed: TransformOutput,
    output_mappings: Option<Vec<RelationalOutputMapping>>,
    defer_rejected_hash: bool,
) -> Result<EvaluatedSessionCheck, RelationalTransformError> {
    let SessionTransformInputs { seed, payloads } = inputs;
    let seed_sample = seed.sample;
    let Some(output) = transformed.output else {
        return check_missing_transform_output(group, seed_sample, &payloads, transformed);
    };
    let payload_samples = payload_sample_ids(&payloads)?;
    if let Some(mappings) = output_mappings.as_deref() {
        validate_output_coverage(mappings, output.len())?;
    }
    if rule.parser_scope == RelationalParserScope::AcrossSessions {
        let output_sha256 = sha256(&output);
        return Ok(EvaluatedSessionCheck {
            check: RelationalSessionCheck {
                session: group.id.clone(),
                seed_sample: Some(seed_sample),
                payload_samples,
                status: RelationalFitStatus::TransformConstraintsSatisfied,
                output_length: Some(output.len()),
                output_sha256: Some(output_sha256),
                falsification: None,
            },
            output: output_mappings.map(|mappings| {
                captured_session_output(
                    group,
                    seed_sample,
                    mappings,
                    output,
                    transformed.work_bytes,
                    true,
                )
            }),
            deferred_hash_output: None,
        });
    }
    let (mut check, validated) =
        validate_session_output(group, seed_sample, payload_samples, rule, &output);
    let (retained_output, deferred_hash_output) = if validated {
        check.output_sha256 = Some(sha256(&output));
        let retained = output_mappings.map(|mappings| {
            captured_session_output(
                group,
                seed_sample,
                mappings,
                output,
                transformed.work_bytes,
                false,
            )
        });
        (retained, None)
    } else if defer_rejected_hash {
        // Defer hashing until a later session in this split succeeds; dropped if all sessions fail
        (None, Some(output))
    } else {
        check.output_sha256 = Some(sha256(&output));
        (None, None)
    };
    Ok(EvaluatedSessionCheck {
        check,
        output: retained_output,
        deferred_hash_output,
    })
}

fn check_missing_transform_output(
    group: &SessionGroup,
    seed_sample: u64,
    payloads: &[LocatedPayload<'_>],
    transformed: TransformOutput,
) -> Result<EvaluatedSessionCheck, RelationalTransformError> {
    let payload_samples = payload_sample_ids(payloads)?;
    let check = if transformed.unresolved_on_budget {
        unresolved_check(group, Some(seed_sample), payload_samples)
    } else {
        failed_check_with_output(
            group,
            Some(seed_sample),
            payload_samples,
            None,
            None,
            RelationalFalsification::TransformFailed {
                reason: transformed
                    .failure
                    .unwrap_or_else(|| "transform failed".to_owned()),
            },
        )
    };
    Ok(EvaluatedSessionCheck {
        check,
        output: None,
        deferred_hash_output: None,
    })
}

fn failed_check(
    group: &SessionGroup,
    seed_sample: Option<u64>,
    payload_samples: Vec<u64>,
    falsification: RelationalFalsification,
) -> RelationalSessionCheck {
    failed_check_with_output(
        group,
        seed_sample,
        payload_samples,
        None,
        None,
        falsification,
    )
}

fn failed_check_with_output(
    group: &SessionGroup,
    seed_sample: Option<u64>,
    payload_samples: Vec<u64>,
    output_length: Option<usize>,
    output_sha256: Option<String>,
    falsification: RelationalFalsification,
) -> RelationalSessionCheck {
    RelationalSessionCheck {
        session: group.id.clone(),
        seed_sample,
        payload_samples,
        status: RelationalFitStatus::Contradicted,
        output_length,
        output_sha256,
        falsification: Some(falsification),
    }
}

fn unresolved_check(
    group: &SessionGroup,
    seed_sample: Option<u64>,
    payload_samples: Vec<u64>,
) -> RelationalSessionCheck {
    RelationalSessionCheck {
        session: group.id.clone(),
        seed_sample,
        payload_samples,
        status: RelationalFitStatus::UnresolvedOnBudget,
        output_length: None,
        output_sha256: None,
        falsification: None,
    }
}

fn fit_from_checks(checks: Vec<RelationalSessionCheck>) -> RelationalFit {
    let mut supported_sessions = Vec::new();
    let mut contradicted_sessions = Vec::new();
    let mut unresolved_sessions = Vec::new();
    for check in &checks {
        match check.status {
            RelationalFitStatus::ConstraintsSatisfied
            | RelationalFitStatus::TransformConstraintsSatisfied => {
                supported_sessions.push(check.session.clone());
            }
            RelationalFitStatus::Contradicted => {
                contradicted_sessions.push(check.session.clone());
            }
            RelationalFitStatus::UnresolvedOnBudget => {
                unresolved_sessions.push(check.session.clone());
            }
            RelationalFitStatus::NotEvaluated => {}
        }
    }
    let status = if !contradicted_sessions.is_empty() {
        RelationalFitStatus::Contradicted
    } else if !unresolved_sessions.is_empty() {
        RelationalFitStatus::UnresolvedOnBudget
    } else if !supported_sessions.is_empty() && supported_sessions.len() == checks.len() {
        if checks
            .iter()
            .any(|check| check.status == RelationalFitStatus::TransformConstraintsSatisfied)
        {
            RelationalFitStatus::TransformConstraintsSatisfied
        } else {
            RelationalFitStatus::ConstraintsSatisfied
        }
    } else {
        RelationalFitStatus::NotEvaluated
    };
    RelationalFit {
        status,
        supported_sessions,
        contradicted_sessions,
        unresolved_sessions,
        checks,
    }
}

pub(super) const fn empty_fit(status: RelationalFitStatus) -> RelationalFit {
    RelationalFit {
        status,
        supported_sessions: Vec::new(),
        contradicted_sessions: Vec::new(),
        unresolved_sessions: Vec::new(),
        checks: Vec::new(),
    }
}

pub(super) fn candidate_status(
    discovery: &RelationalFit,
    heldout: &RelationalFit,
    parser_scope: RelationalParserScope,
) -> RelationalTransformStatus {
    match discovery.status {
        RelationalFitStatus::Contradicted | RelationalFitStatus::NotEvaluated => {
            RelationalTransformStatus::DiscoveryContradicted
        }
        RelationalFitStatus::UnresolvedOnBudget => RelationalTransformStatus::UnresolvedOnBudget,
        RelationalFitStatus::ConstraintsSatisfied
        | RelationalFitStatus::TransformConstraintsSatisfied
            if heldout.checks.is_empty() && heldout.status == RelationalFitStatus::NotEvaluated =>
        {
            RelationalTransformStatus::DiscoveryOnlyHypothesis
        }
        RelationalFitStatus::ConstraintsSatisfied
        | RelationalFitStatus::TransformConstraintsSatisfied => match heldout.status {
            RelationalFitStatus::ConstraintsSatisfied => {
                if parser_scope == RelationalParserScope::AcrossSessions {
                    RelationalTransformStatus::AwaitingAcrossSessionValidation
                } else {
                    RelationalTransformStatus::HeldoutConstraintsSatisfied
                }
            }
            RelationalFitStatus::TransformConstraintsSatisfied => {
                RelationalTransformStatus::AwaitingAcrossSessionValidation
            }
            RelationalFitStatus::Contradicted => {
                RelationalTransformStatus::ContradictedByHeldoutSession
            }
            RelationalFitStatus::UnresolvedOnBudget | RelationalFitStatus::NotEvaluated => {
                RelationalTransformStatus::UnresolvedOnBudget
            }
        },
    }
}

#[cfg(test)]
#[path = "../../../../tests/protocol/relational/search/replay_unit.rs"]
mod unit_tests;
