use super::super::model::{
    RelationalAppliedOutput, RelationalByteRangeLocator, RelationalCoordinateBasis,
    RelationalCounterReset, RelationalFalsification, RelationalFit, RelationalFitStatus,
    RelationalLengthField, RelationalOperationTemplate, RelationalOutputMapping,
    RelationalParserScope, RelationalRecordSample, RelationalSessionCheck,
    RelationalSha256CounterXor, RelationalTransformError, RelationalTransformLimits,
    RelationalTransformRule, RelationalTransformStatus,
};
use super::{
    input::{SelectorIndex, SessionGroup, group_sessions},
    prefix_cache::{PrefixSelectionIdentity, PrefixSessionSelection},
};
use crate::{
    artifact::{ArtifactValidationOutcome, ArtifactValidator},
    derivation::{self, CounterWidth, StepFailure, StepStatus},
    integer::decode_unsigned,
    protocol::ByteOrder,
    sha256,
};

type SessionCheckResult<T> = Result<Result<T, RelationalSessionCheck>, RelationalTransformError>;

#[cfg(test)]
#[path = "../../../../tests/protocol/relational/search/replay.rs"]
mod prefix_work_tests;

pub(super) struct LocatedPayload<'a> {
    sample: u64,
    sample_index: usize,
    source_range: crate::protocol::ByteRange,
    pub(super) bytes: &'a [u8],
}

// Include the matching index, payload vector, and failure receipts with collection slack
pub(super) const fn saved_output_validation_record_bytes() -> usize {
    2 * size_of::<LocatedPayload<'static>>() + 4 * size_of::<usize>() + 2 * size_of::<u64>()
}

pub(super) struct LocatedSeed<'a> {
    sample: u64,
    sample_index: usize,
    range: crate::protocol::ByteRange,
    pub(super) bytes: &'a [u8],
}

pub(super) struct PrefixProbeMessage<'a> {
    pub(super) sample: u64,
    pub(super) context: crate::protocol::MessageContext,
    pub(super) source_range: crate::protocol::ByteRange,
    pub(super) input: &'a [u8],
    pub(super) output: Vec<u8>,
}

pub(super) struct PrefixProbeOutput<'a> {
    pub(super) messages: Vec<PrefixProbeMessage<'a>>,
    pub(super) work_bytes: usize,
}

pub(super) struct PreparedPrefixDiscovery<'a> {
    discovery: Vec<PreparedPrefixSession<'a>>,
    common_prefix_length: usize,
    operation: RelationalSha256CounterXor,
    selection_identity: Option<PrefixSelectionIdentity>,
}

pub(super) struct ReadyPrefixDiscovery<'a> {
    prepared: PreparedPrefixDiscovery<'a>,
    transform_work_bytes: usize,
}

// A rejected rule and an unavailable ordering probe have different coverage meanings
pub(super) enum PrefixPreparation<T> {
    Ready(T),
    Contradicted,
    NotApplicable,
}

pub(super) enum PrefixAdmission<T> {
    Ready(T),
    WorkLimited,
}

impl<'a> PreparedPrefixDiscovery<'a> {
    pub(super) const fn take_selection_identity(&mut self) -> Option<PrefixSelectionIdentity> {
        self.selection_identity.take()
    }

    pub(super) const fn operation(&self) -> RelationalSha256CounterXor {
        self.operation
    }

    pub(super) fn within_work_limit(
        self,
        maximum_work_bytes: usize,
    ) -> Result<PrefixAdmission<ReadyPrefixDiscovery<'a>>, RelationalTransformError> {
        let transform_work_bytes = prefix_transform_work(
            &self.discovery,
            self.common_prefix_length,
            self.operation.counter_width,
        )?;
        if transform_work_bytes > maximum_work_bytes {
            return Ok(PrefixAdmission::WorkLimited);
        }
        Ok(PrefixAdmission::Ready(ReadyPrefixDiscovery {
            prepared: self,
            transform_work_bytes,
        }))
    }
}

struct PreparedPrefixSession<'a> {
    seed: LocatedSeed<'a>,
    payload: LocatedPayload<'a>,
}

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

fn validate_rule_coordinates(
    rule: &RelationalTransformRule,
) -> Result<(), RelationalTransformError> {
    if rule.seed_locator.coordinate_basis != RelationalCoordinateBasis::MessageStartV1 {
        return Err(RelationalTransformError::InvalidPlan(
            "seed locator coordinates must be message-relative",
        ));
    }
    if rule.payload_locator.coordinate_basis == RelationalCoordinateBasis::SeedRangeEndV1
        && (rule.payload_locator.direction != rule.seed_locator.direction
            || rule
                .seed_locator
                .value_length
                .is_none_or(|length| length == 0)
            || rule.seed_locator.declared_length.is_none())
    {
        return Err(RelationalTransformError::InvalidPlan(
            "seed-relative payload coordinates require the same direction and a declared fixed seed",
        ));
    }
    Ok(())
}

const fn validate_replay_limits(
    limits: RelationalTransformLimits,
) -> Result<(), RelationalTransformError> {
    if limits.max_records_per_session == 0
        || limits.max_record_bytes == 0
        || limits.max_total_bytes == 0
        || limits.max_seed_bytes == 0
    {
        return Err(RelationalTransformError::InvalidPlan(
            "relational replay limits must be positive",
        ));
    }
    Ok(())
}

fn one_session_group(
    samples: &[RelationalRecordSample<'_>],
    limits: RelationalTransformLimits,
) -> Result<SessionGroup, RelationalTransformError> {
    let mut groups = group_sessions(samples, limits, &mut || Ok(()))?;
    if groups.len() != 1 {
        return Err(RelationalTransformError::InvalidInput(
            "relational rule replay requires exactly one complete session",
        ));
    }
    groups.pop().ok_or(RelationalTransformError::InvalidInput(
        "relational session group is missing",
    ))
}

enum MatchedSamples<'a> {
    Slice(&'a [usize]),
    Single([usize; 1]),
    Owned(Vec<usize>),
}

impl MatchedSamples<'_> {
    fn as_slice(&self) -> &[usize] {
        match self {
            Self::Slice(slice) => slice,
            Self::Single(single) => single,
            Self::Owned(owned) => owned,
        }
    }
}

enum LocateFailure {
    SeedMessageCount {
        seed_sample: Option<u64>,
        observed: usize,
    },
    MissingSeedLength {
        seed_sample: u64,
    },
    SeedLengthExceedsLimit {
        seed_sample: u64,
        length: usize,
        limit: usize,
    },
    SeedLengthMismatch {
        seed_sample: u64,
        expected: usize,
        observed: Option<u64>,
    },
    SeedRangeOverflow {
        seed_sample: u64,
    },
    SeedRangeUnavailable {
        seed_sample: u64,
    },
    NoPayloadMessages {
        seed_sample: u64,
    },
    PayloadRangeUnavailable {
        seed_sample: u64,
        payload_samples: Vec<u64>,
    },
    EmptyPayloadRange {
        seed_sample: u64,
        payload_samples: Vec<u64>,
    },
    PayloadLengthExceedsLimit {
        seed_sample: u64,
        payload_samples: Vec<u64>,
        length: usize,
        limit: usize,
    },
    PayloadLengthMismatch {
        seed_sample: u64,
        payload_samples: Vec<u64>,
        expected: usize,
        observed: Option<u64>,
    },
}

impl LocateFailure {
    fn into_contradiction(self) -> RelationalTransformError {
        let message = match self {
            Self::SeedMessageCount { observed, .. } => {
                format!("seed locator selected {observed} messages")
            }
            Self::MissingSeedLength { .. } => "seed locator has no fixed seed length".to_owned(),
            Self::SeedLengthExceedsLimit { length, limit, .. } => {
                format!("seed length {length} exceeds replay limit {limit}")
            }
            Self::SeedLengthMismatch {
                expected, observed, ..
            } => format!("seed length field decoded to {observed:?}, expected {expected}"),
            Self::SeedRangeOverflow { .. } => "seed range overflowed".to_owned(),
            Self::SeedRangeUnavailable { .. } => "located seed range is unavailable".to_owned(),
            Self::NoPayloadMessages { .. } => "payload locator selected no messages".to_owned(),
            Self::PayloadRangeUnavailable { .. } => {
                "located payload range is unavailable".to_owned()
            }
            Self::EmptyPayloadRange { .. } => "located payload range is empty".to_owned(),
            Self::PayloadLengthExceedsLimit { length, limit, .. } => {
                format!("payload length {length} exceeds replay limit {limit}")
            }
            Self::PayloadLengthMismatch {
                expected, observed, ..
            } => format!("payload length field decoded to {observed:?}, expected {expected}"),
        };
        RelationalTransformError::RuleContradicted(message)
    }

    fn into_session_check(self, group: &SessionGroup) -> RelationalSessionCheck {
        match self {
            Self::SeedMessageCount {
                seed_sample,
                observed,
            } => failed_check(
                group,
                seed_sample,
                Vec::new(),
                RelationalFalsification::SeedMessageCount { observed },
            ),
            Self::MissingSeedLength { seed_sample }
            | Self::SeedLengthExceedsLimit { seed_sample, .. }
            | Self::SeedRangeOverflow { seed_sample }
            | Self::SeedRangeUnavailable { seed_sample } => failed_check(
                group,
                Some(seed_sample),
                Vec::new(),
                RelationalFalsification::SeedRangeUnavailable,
            ),
            Self::SeedLengthMismatch {
                seed_sample,
                expected,
                observed,
            } => failed_check(
                group,
                Some(seed_sample),
                Vec::new(),
                RelationalFalsification::SeedLengthMismatch { expected, observed },
            ),
            Self::NoPayloadMessages { seed_sample } => failed_check(
                group,
                Some(seed_sample),
                Vec::new(),
                RelationalFalsification::NoPayloadMessages,
            ),
            Self::PayloadRangeUnavailable {
                seed_sample,
                payload_samples,
            }
            | Self::EmptyPayloadRange {
                seed_sample,
                payload_samples,
            }
            | Self::PayloadLengthExceedsLimit {
                seed_sample,
                payload_samples,
                ..
            } => failed_check(
                group,
                Some(seed_sample),
                payload_samples,
                RelationalFalsification::EmptyPayloadRange,
            ),
            Self::PayloadLengthMismatch {
                seed_sample,
                payload_samples,
                expected,
                observed,
            } => failed_check(
                group,
                Some(seed_sample),
                payload_samples,
                RelationalFalsification::PayloadLengthMismatch { expected, observed },
            ),
        }
    }
}

fn locate_seed<'a>(
    samples: &[RelationalRecordSample<'a>],
    group: &SessionGroup,
    index: Option<&SelectorIndex>,
    rule: &RelationalTransformRule,
    limits: RelationalTransformLimits,
) -> Result<Result<LocatedSeed<'a>, LocateFailure>, RelationalTransformError> {
    validate_rule_coordinates(rule)?;
    let seed_matches = locator_matches(samples, group, index, &rule.seed_locator)?;
    let matched = seed_matches.as_slice();
    if matched.len() != 1 {
        let seed_sample = matched
            .first()
            .and_then(|sample_index| samples.get(*sample_index))
            .map(|sample| sample.sample);
        return Ok(Err(LocateFailure::SeedMessageCount {
            seed_sample,
            observed: matched.len(),
        }));
    }
    let Some(&seed_index) = matched.first() else {
        return Err(RelationalTransformError::InvalidInput(
            "seed locator count changed during replay",
        ));
    };
    let seed_sample = samples
        .get(seed_index)
        .ok_or(RelationalTransformError::InvalidInput(
            "seed locator references a missing message",
        ))?;
    let Some(seed_length) = rule.seed_locator.value_length else {
        return Ok(Err(LocateFailure::MissingSeedLength {
            seed_sample: seed_sample.sample,
        }));
    };
    if seed_length > limits.max_seed_bytes {
        return Ok(Err(LocateFailure::SeedLengthExceedsLimit {
            seed_sample: seed_sample.sample,
            length: seed_length,
            limit: limits.max_seed_bytes,
        }));
    }
    if let Some(field) = rule.seed_locator.declared_length {
        let observed = declared_length_value(seed_sample.bytes, field);
        if observed != u64::try_from(seed_length).ok() {
            return Ok(Err(LocateFailure::SeedLengthMismatch {
                seed_sample: seed_sample.sample,
                expected: seed_length,
                observed,
            }));
        }
    }
    let Some(seed_end) = rule.seed_locator.value_offset.checked_add(seed_length) else {
        return Ok(Err(LocateFailure::SeedRangeOverflow {
            seed_sample: seed_sample.sample,
        }));
    };
    let Some(seed) = seed_sample
        .bytes
        .get(rule.seed_locator.value_offset..seed_end)
    else {
        return Ok(Err(LocateFailure::SeedRangeUnavailable {
            seed_sample: seed_sample.sample,
        }));
    };
    Ok(Ok(LocatedSeed {
        sample: seed_sample.sample,
        sample_index: seed_index,
        range: crate::protocol::ByteRange {
            start: rule.seed_locator.value_offset,
            end: seed_end,
        },
        bytes: seed,
    }))
}

fn replay_seed<'a>(
    samples: &[RelationalRecordSample<'a>],
    group: &SessionGroup,
    rule: &RelationalTransformRule,
    limits: RelationalTransformLimits,
) -> Result<LocatedSeed<'a>, RelationalTransformError> {
    match locate_seed(samples, group, None, rule, limits)? {
        Ok(seed) => Ok(seed),
        Err(failure) => Err(failure.into_contradiction()),
    }
}

fn reserve_exact<T>(values: &mut Vec<T>, len: usize) -> Result<(), RelationalTransformError> {
    values
        .try_reserve_exact(len)
        .map_err(|_| RelationalTransformError::AllocationFailed)
}

fn locate_payloads<'a>(
    samples: &[RelationalRecordSample<'a>],
    group: &SessionGroup,
    index: Option<&SelectorIndex>,
    rule: &RelationalTransformRule,
    limits: RelationalTransformLimits,
    seed: &LocatedSeed<'_>,
) -> Result<Result<Vec<LocatedPayload<'a>>, LocateFailure>, RelationalTransformError> {
    let payload_matches = payload_locator_matches(samples, group, index, rule, seed)?;
    let matched = payload_matches.as_slice();
    if matched.is_empty() {
        return Ok(Err(LocateFailure::NoPayloadMessages {
            seed_sample: seed.sample,
        }));
    }
    let mut payloads = Vec::new();
    reserve_exact(&mut payloads, matched.len())?;
    let mut payload_length = 0_usize;
    for &sample_index in matched {
        let sample = samples
            .get(sample_index)
            .ok_or(RelationalTransformError::InvalidInput(
                "payload locator references a missing message",
            ))?;
        let Some(source_range) =
            payload_source_range(&rule.payload_locator, seed, sample.bytes.len())
        else {
            return Ok(Err(LocateFailure::PayloadRangeUnavailable {
                seed_sample: seed.sample,
                payload_samples: payload_sample_ids(&payloads)?,
            }));
        };
        let Some(bytes) = sample
            .bytes
            .get(source_range.start..source_range.end)
            .filter(|range| !range.is_empty())
        else {
            return Ok(Err(LocateFailure::EmptyPayloadRange {
                seed_sample: seed.sample,
                payload_samples: payload_sample_ids(&payloads)?,
            }));
        };
        payload_length = payload_length.checked_add(bytes.len()).ok_or(
            RelationalTransformError::InvalidInput("located payload length overflowed"),
        )?;
        if payload_length > limits.max_total_bytes {
            return Ok(Err(LocateFailure::PayloadLengthExceedsLimit {
                seed_sample: seed.sample,
                payload_samples: payload_sample_ids(&payloads)?,
                length: payload_length,
                limit: limits.max_total_bytes,
            }));
        }
        if rule.payload_locator.declared_length.is_some() {
            let expected = bytes.len();
            let observed =
                locator_declared_length_value(sample.bytes, &rule.payload_locator, seed.range.end);
            if observed != u64::try_from(expected).ok() {
                return Ok(Err(LocateFailure::PayloadLengthMismatch {
                    seed_sample: seed.sample,
                    payload_samples: payload_sample_ids(&payloads)?,
                    expected,
                    observed,
                }));
            }
        }
        payloads.push(LocatedPayload {
            sample: sample.sample,
            sample_index,
            source_range,
            bytes,
        });
    }
    Ok(Ok(payloads))
}

fn replay_payloads<'a>(
    samples: &[RelationalRecordSample<'a>],
    group: &SessionGroup,
    rule: &RelationalTransformRule,
    limits: RelationalTransformLimits,
    seed: &LocatedSeed<'_>,
) -> Result<Vec<LocatedPayload<'a>>, RelationalTransformError> {
    match locate_payloads(samples, group, None, rule, limits, seed)? {
        Ok(payloads) => Ok(payloads),
        Err(failure) => Err(failure.into_contradiction()),
    }
}

/// Resolve the rule's training selections and operation-dependent capacity checks
pub(super) fn prepare_candidate_prefix<'a>(
    samples: &[RelationalRecordSample<'a>],
    discovery_groups: &[SessionGroup],
    rule: &RelationalTransformRule,
    limits: RelationalTransformLimits,
    maximum_prefix_bytes: usize,
) -> Result<PrefixPreparation<PreparedPrefixDiscovery<'a>>, RelationalTransformError> {
    if maximum_prefix_bytes == 0 {
        return Ok(PrefixPreparation::NotApplicable);
    }
    let operation = rule.operation.sha256_counter_xor();
    let (discovery, common_prefix_length) = match prepare_prefix_discovery(
        samples,
        discovery_groups,
        rule,
        limits,
        maximum_prefix_bytes,
        operation.counter_width,
        operation.initial_counter,
    )? {
        PrefixPreparation::Ready(prepared) => prepared,
        PrefixPreparation::Contradicted => return Ok(PrefixPreparation::Contradicted),
        PrefixPreparation::NotApplicable => return Ok(PrefixPreparation::NotApplicable),
    };
    let selection_identity =
        prefix_selection_identity(discovery_groups, &discovery, common_prefix_length)?;
    Ok(PrefixPreparation::Ready(PreparedPrefixDiscovery {
        discovery,
        common_prefix_length,
        operation,
        selection_identity,
    }))
}

/// Transform the already validated bounded training prefixes
pub(super) fn transform_prepared_prefix<'a>(
    samples: &[RelationalRecordSample<'a>],
    ready: ReadyPrefixDiscovery<'a>,
) -> Result<PrefixProbeOutput<'a>, RelationalTransformError> {
    let prepared = ready.prepared;
    let parameters = prepared.operation;
    let messages = transform_prefix_discovery(
        samples,
        prepared.discovery,
        parameters,
        prepared.common_prefix_length,
    )?;
    Ok(PrefixProbeOutput {
        messages,
        work_bytes: ready.transform_work_bytes,
    })
}

fn prefix_selection_identity(
    groups: &[SessionGroup],
    discovery: &[PreparedPrefixSession<'_>],
    common_prefix_length: usize,
) -> Result<Option<PrefixSelectionIdentity>, RelationalTransformError> {
    if groups.len() != discovery.len() {
        return Err(RelationalTransformError::InvalidInput(
            "prefix selections do not match discovery sessions",
        ));
    }
    let identity_bytes = discovery
        .len()
        .checked_mul(std::mem::size_of::<PrefixSessionSelection>());
    if identity_bytes.is_none_or(|bytes| {
        bytes > crate::protocol::observation::ObservationLimits::default().max_report_bytes
    }) {
        return Ok(None);
    }
    let mut selections = Vec::new();
    if selections.try_reserve_exact(discovery.len()).is_err() {
        return Ok(None);
    }
    for (session_index, prepared) in discovery.iter().enumerate() {
        // Sample indexes and ranges refer to the immutable inputs of this ranking pass
        let prefix_end = prepared
            .payload
            .source_range
            .start
            .checked_add(common_prefix_length)
            .ok_or(RelationalTransformError::InvalidInput(
                "prefix selection range overflowed",
            ))?;
        selections.push(PrefixSessionSelection {
            session_index,
            seed_sample_index: prepared.seed.sample_index,
            seed_start: prepared.seed.range.start,
            seed_end: prepared.seed.range.end,
            payload_sample_index: prepared.payload.sample_index,
            payload_start: prepared.payload.source_range.start,
            payload_end: prepared.payload.source_range.end,
            prefix_end,
        });
    }
    Ok(Some(PrefixSelectionIdentity(selections)))
}

fn prepare_prefix_discovery<'a>(
    samples: &[RelationalRecordSample<'a>],
    discovery_groups: &[SessionGroup],
    rule: &RelationalTransformRule,
    limits: RelationalTransformLimits,
    maximum_prefix_bytes: usize,
    counter_width: CounterWidth,
    initial_counter: u64,
) -> Result<PrefixPreparation<(Vec<PreparedPrefixSession<'a>>, usize)>, RelationalTransformError> {
    let mut discovery = Vec::new();
    reserve_exact(&mut discovery, discovery_groups.len())?;
    let mut common_prefix_length = maximum_prefix_bytes;
    let mut applicable = true;

    for group in discovery_groups {
        let prepared = match prepare_prefix_session(
            samples,
            group,
            rule,
            limits,
            counter_width,
            initial_counter,
        )? {
            PrefixPreparation::Ready(prepared) => prepared,
            PrefixPreparation::Contradicted => return Ok(PrefixPreparation::Contradicted),
            PrefixPreparation::NotApplicable => {
                applicable = false;
                continue;
            }
        };
        common_prefix_length = common_prefix_length.min(prepared.payload.bytes.len());
        discovery.push(prepared);
    }
    if !applicable || common_prefix_length == 0 {
        return Ok(PrefixPreparation::NotApplicable);
    }
    Ok(PrefixPreparation::Ready((discovery, common_prefix_length)))
}

fn prefix_transform_work(
    discovery: &[PreparedPrefixSession<'_>],
    prefix_length: usize,
    counter_width: CounterWidth,
) -> Result<usize, RelationalTransformError> {
    discovery
        .iter()
        .try_fold(0_usize, |total, prepared| {
            let work = derivation::sha256_counter_xor_work(
                prefix_length,
                prepared.seed.bytes.len(),
                counter_width,
            )?;
            total.checked_add(work)
        })
        .ok_or(RelationalTransformError::InvalidPlan(
            "prefix probe work estimate overflowed",
        ))
}

fn transform_prefix_discovery<'a>(
    samples: &[RelationalRecordSample<'a>],
    discovery: Vec<PreparedPrefixSession<'a>>,
    parameters: RelationalSha256CounterXor,
    common_prefix_length: usize,
) -> Result<Vec<PrefixProbeMessage<'a>>, RelationalTransformError> {
    let mut messages = Vec::new();
    reserve_exact(&mut messages, discovery.len())?;
    for prepared in discovery {
        let input = prepared.payload.bytes.get(..common_prefix_length).ok_or(
            RelationalTransformError::InvalidInput(
                "prefix probe range is unavailable after preflight",
            ),
        )?;
        let output = match derivation::preview_sha256_counter_xor(
            input,
            prepared.seed.bytes,
            parameters.initial_counter,
            parameters.counter_width,
            parameters.counter_byte_order,
            parameters.seed_order,
        ) {
            Ok(output) => output,
            Err(crate::derivation::StepFailure::AllocationFailed) => {
                return Err(RelationalTransformError::AllocationFailed);
            }
            Err(_) => {
                return Err(RelationalTransformError::InvalidPlan(
                    "prefix transform failed after capacity preflight",
                ));
            }
        };
        let sample = samples.get(prepared.payload.sample_index).ok_or(
            RelationalTransformError::InvalidInput("prefix probe references a missing sample"),
        )?;
        let source_end = prepared
            .payload
            .source_range
            .start
            .checked_add(common_prefix_length)
            .ok_or(RelationalTransformError::InvalidInput(
                "prefix probe source range overflowed",
            ))?;
        messages.push(PrefixProbeMessage {
            sample: prepared.payload.sample,
            context: sample.context.clone(),
            source_range: crate::protocol::ByteRange {
                start: prepared.payload.source_range.start,
                end: source_end,
            },
            input,
            output,
        });
    }
    Ok(messages)
}

fn prepare_prefix_session<'a>(
    samples: &[RelationalRecordSample<'a>],
    group: &SessionGroup,
    rule: &RelationalTransformRule,
    limits: RelationalTransformLimits,
    counter_width: CounterWidth,
    initial_counter: u64,
) -> Result<PrefixPreparation<PreparedPrefixSession<'a>>, RelationalTransformError> {
    let seed = match replay_seed(samples, group, rule, limits) {
        Ok(seed) => seed,
        Err(RelationalTransformError::RuleContradicted(_)) => {
            return Ok(PrefixPreparation::Contradicted);
        }
        Err(error) => return Err(error),
    };
    let payloads = match replay_payloads(samples, group, rule, limits, &seed) {
        Ok(payloads) => payloads,
        Err(RelationalTransformError::RuleContradicted(_)) => {
            return Ok(PrefixPreparation::Contradicted);
        }
        Err(error) => return Err(error),
    };
    // With one payload, continuous and per-message resets have the same prefix state
    if !capacity_supports_full_payloads(
        &payloads,
        initial_counter,
        counter_width,
        rule.counter_reset,
    ) {
        return Ok(PrefixPreparation::Contradicted);
    }
    if payloads.len() != 1 {
        return Ok(PrefixPreparation::NotApplicable);
    }
    Ok(PrefixPreparation::Ready(PreparedPrefixSession {
        seed,
        payload: payloads
            .into_iter()
            .next()
            .ok_or(RelationalTransformError::InvalidInput(
                "prefix payload disappeared after selection",
            ))?,
    }))
}

fn capacity_supports_full_payloads(
    payloads: &[LocatedPayload<'_>],
    initial_counter: u64,
    counter_width: CounterWidth,
    reset: RelationalCounterReset,
) -> bool {
    match reset {
        RelationalCounterReset::Continuous => payloads
            .iter()
            .try_fold(0_usize, |total, payload| {
                total.checked_add(payload.bytes.len())
            })
            .is_some_and(|length| {
                derivation::validate_sha256_counter_xor_capacity(
                    length,
                    initial_counter,
                    counter_width,
                )
                .is_ok()
            }),
        RelationalCounterReset::PerRecord => payloads.iter().all(|payload| {
            derivation::validate_sha256_counter_xor_capacity(
                payload.bytes.len(),
                initial_counter,
                counter_width,
            )
            .is_ok()
        }),
    }
}

fn payload_locator_matches<'a>(
    samples: &[RelationalRecordSample<'_>],
    group: &SessionGroup,
    index: Option<&'a SelectorIndex>,
    rule: &RelationalTransformRule,
    seed: &LocatedSeed<'_>,
) -> Result<MatchedSamples<'a>, RelationalTransformError> {
    if rule.payload_locator.coordinate_basis == RelationalCoordinateBasis::MessageStartV1 {
        return locator_matches(samples, group, index, &rule.payload_locator);
    }

    let marker_start =
        offset_for_locator(&rule.payload_locator, seed.range.end, true).ok_or_else(|| {
            RelationalTransformError::RuleContradicted("locator coordinate overflowed".to_owned())
        })?;
    let matches = samples.get(seed.sample_index).is_some_and(|sample| {
        let direction_matches_payload = sample.context.direction == rule.payload_locator.direction;
        let same_seed_sample = sample.sample == seed.sample;
        let marker_matches = sample
            .bytes
            .get(marker_start..)
            .and_then(|tail| tail.get(..rule.payload_locator.marker.len()))
            == Some(rule.payload_locator.marker.as_slice());
        direction_matches_payload && same_seed_sample && marker_matches
    });
    if !matches {
        return Ok(MatchedSamples::Slice(&[]));
    }
    Ok(MatchedSamples::Single([seed.sample_index]))
}

fn resolve_coordinate_offset(
    basis: RelationalCoordinateBasis,
    offset: usize,
    seed_end: usize,
) -> Result<usize, RelationalTransformError> {
    let base = match basis {
        RelationalCoordinateBasis::MessageStartV1 => 0,
        RelationalCoordinateBasis::SeedRangeEndV1 => seed_end,
    };
    base.checked_add(offset).ok_or_else(|| {
        RelationalTransformError::RuleContradicted("locator coordinate overflowed".to_owned())
    })
}

fn payload_source_range(
    locator: &RelationalByteRangeLocator,
    seed: &LocatedSeed<'_>,
    sample_length: usize,
) -> Option<crate::protocol::ByteRange> {
    let start = offset_for_locator(locator, seed.range.end, false)?;
    let end = match locator.value_length {
        Some(length) => start.checked_add(length)?,
        None => sample_length,
    };
    (start < end).then_some(crate::protocol::ByteRange { start, end })
}

const fn offset_for_locator(
    locator: &RelationalByteRangeLocator,
    seed_end: usize,
    marker: bool,
) -> Option<usize> {
    let offset = if marker {
        locator.marker_offset
    } else {
        locator.value_offset
    };
    match locator.coordinate_basis {
        RelationalCoordinateBasis::MessageStartV1 => Some(offset),
        RelationalCoordinateBasis::SeedRangeEndV1 => seed_end.checked_add(offset),
    }
}

fn locator_declared_length_value(
    bytes: &[u8],
    locator: &RelationalByteRangeLocator,
    seed_end: usize,
) -> Option<u64> {
    let field = locator.declared_length?;
    let offset =
        resolve_coordinate_offset(locator.coordinate_basis, field.offset, seed_end).ok()?;
    declared_length_value(bytes, RelationalLengthField { offset, ..field })
}

fn transformed_bytes(
    transformed: TransformOutput,
) -> Result<(Vec<u8>, usize), RelationalTransformError> {
    let TransformOutput {
        output,
        work_bytes,
        unresolved_on_budget,
        failure,
    } = transformed;
    output.map(|bytes| (bytes, work_bytes)).ok_or_else(|| {
        if unresolved_on_budget {
            RelationalTransformError::RuleWorkLimit
        } else {
            RelationalTransformError::RuleContradicted(
                failure.unwrap_or_else(|| "canonical transform produced no output".to_owned()),
            )
        }
    })
}

fn applied_output(
    group: SessionGroup,
    seed_sample: u64,
    payloads: &[LocatedPayload<'_>],
    bytes: Vec<u8>,
    rule: &RelationalTransformRule,
    work_bytes: usize,
) -> Result<RelationalAppliedOutput, RelationalTransformError> {
    let payload_mappings = payload_output_mappings(payloads)?;
    validate_output_coverage(&payload_mappings, bytes.len())?;
    let parser_validation_deferred = rule.parser_scope == RelationalParserScope::AcrossSessions;
    if !parser_validation_deferred {
        match ArtifactValidator::default().validate_as(rule.parser_format, &bytes) {
            ArtifactValidationOutcome::Validated { range, .. }
                if range.offset == 0 && range.length == bytes.len() => {}
            outcome => {
                return Err(RelationalTransformError::RuleContradicted(format!(
                    "exact parser check failed: {outcome:?}"
                )));
            }
        }
    }
    Ok(RelationalAppliedOutput {
        session: group.id,
        session_order: group.session_order,
        seed_sample,
        payload_mappings,
        bytes,
        parser_validation_deferred,
        work_bytes,
    })
}

fn payload_output_mappings(
    payloads: &[LocatedPayload<'_>],
) -> Result<Vec<RelationalOutputMapping>, RelationalTransformError> {
    let mut mappings = Vec::new();
    reserve_exact(&mut mappings, payloads.len())?;
    let mut start = 0_usize;
    for payload in payloads {
        let end = start.checked_add(payload.bytes.len()).ok_or(
            RelationalTransformError::InvalidInput("transformed payload range overflowed"),
        )?;
        mappings.push(RelationalOutputMapping {
            sample: payload.sample,
            source_range: payload.source_range,
            output_range: crate::protocol::ByteRange { start, end },
        });
        start = end;
    }
    Ok(mappings)
}

fn payload_sample_ids(
    payloads: &[LocatedPayload<'_>],
) -> Result<Vec<u64>, RelationalTransformError> {
    let mut samples = Vec::new();
    reserve_exact(&mut samples, payloads.len())?;
    samples.extend(payloads.iter().map(|payload| payload.sample));
    Ok(samples)
}

fn validate_output_coverage(
    mappings: &[RelationalOutputMapping],
    output_length: usize,
) -> Result<(), RelationalTransformError> {
    let mut next_output_start = 0_usize;
    for mapping in mappings {
        if mapping.output_range.start != next_output_start
            || mapping.output_range.end <= mapping.output_range.start
        {
            return Err(RelationalTransformError::InvalidInput(
                "relational output mappings do not cover the transformed bytes",
            ));
        }
        next_output_start = mapping.output_range.end;
    }
    if mappings.is_empty() || next_output_start != output_length {
        return Err(RelationalTransformError::InvalidInput(
            "relational output mappings do not cover the transformed bytes",
        ));
    }
    Ok(())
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

pub(super) struct SessionTransformInputs<'a> {
    pub(super) seed: LocatedSeed<'a>,
    pub(super) payloads: Vec<LocatedPayload<'a>>,
}

fn prepare_session_inputs<'a>(
    samples: &[RelationalRecordSample<'a>],
    group: &SessionGroup,
    index: Option<&SelectorIndex>,
    rule: &RelationalTransformRule,
    limits: RelationalTransformLimits,
) -> SessionCheckResult<SessionTransformInputs<'a>> {
    let seed = match locate_seed(samples, group, index, rule, limits)? {
        Ok(seed) => seed,
        Err(failure) => return Ok(Err(failure.into_session_check(group))),
    };
    let payloads = match locate_payloads(samples, group, index, rule, limits, &seed)? {
        Ok(payloads) => payloads,
        Err(failure) => return Ok(Err(failure.into_session_check(group))),
    };
    Ok(Ok(SessionTransformInputs { seed, payloads }))
}

// Re-resolve the frozen locators before checking the saved transform
pub(super) fn saved_output_inputs<'a>(
    samples: &[RelationalRecordSample<'a>],
    group: &SessionGroup,
    rule: &RelationalTransformRule,
    limits: RelationalTransformLimits,
    output: &RelationalAppliedOutput,
) -> Result<Option<SessionTransformInputs<'a>>, RelationalTransformError> {
    let Ok(inputs) = prepare_session_inputs(samples, group, None, rule, limits)? else {
        return Ok(None);
    };
    let matches = inputs.seed.sample == output.seed_sample
        && inputs.payloads.len() == output.payload_mappings.len()
        && inputs
            .payloads
            .iter()
            .zip(&output.payload_mappings)
            .all(|(payload, mapping)| {
                payload.sample == mapping.sample && payload.source_range == mapping.source_range
            });
    Ok(matches.then_some(inputs))
}

fn declared_length_value(
    bytes: &[u8],
    field: super::super::model::RelationalLengthField,
) -> Option<u64> {
    let end = field.offset.checked_add(field.width.byte_length())?;
    decode_unsigned(
        bytes.get(field.offset..end)?,
        field.byte_order == ByteOrder::LittleEndian,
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

fn captured_session_output(
    group: &SessionGroup,
    seed_sample: u64,
    payload_mappings: Vec<RelationalOutputMapping>,
    bytes: Vec<u8>,
    work_bytes: usize,
    parser_validation_deferred: bool,
) -> RelationalAppliedOutput {
    RelationalAppliedOutput {
        session: group.id.clone(),
        session_order: group.session_order,
        seed_sample,
        payload_mappings,
        bytes,
        parser_validation_deferred,
        work_bytes,
    }
}

fn validate_session_output(
    group: &SessionGroup,
    seed_sample: u64,
    payload_samples: Vec<u64>,
    rule: &RelationalTransformRule,
    output: &[u8],
) -> (RelationalSessionCheck, bool) {
    let format = rule.parser_format;
    let (status, falsification) = match ArtifactValidator::default().validate_as(format, output) {
        ArtifactValidationOutcome::Validated { range, .. }
            if range.offset == 0 && range.length == output.len() =>
        {
            (RelationalFitStatus::ConstraintsSatisfied, None)
        }
        ArtifactValidationOutcome::Validated { range, .. } => (
            RelationalFitStatus::Contradicted,
            Some(RelationalFalsification::ParserRangeMismatch {
                format,
                offset: range.offset,
                length: range.length,
            }),
        ),
        ArtifactValidationOutcome::BoundaryUnproven { .. } => (
            RelationalFitStatus::Contradicted,
            Some(RelationalFalsification::BoundaryUnproven { format }),
        ),
        ArtifactValidationOutcome::Rejected { reason, .. } => (
            RelationalFitStatus::Contradicted,
            Some(RelationalFalsification::ParserRejected { format, reason }),
        ),
        ArtifactValidationOutcome::Omitted { reason, .. } => (
            RelationalFitStatus::UnresolvedOnBudget,
            Some(RelationalFalsification::ParserOmitted { format, reason }),
        ),
        ArtifactValidationOutcome::Unsupported { .. } => (
            RelationalFitStatus::Contradicted,
            Some(RelationalFalsification::ParserUnsupported { format }),
        ),
    };
    let validated = status == RelationalFitStatus::ConstraintsSatisfied;
    (
        RelationalSessionCheck {
            session: group.id.clone(),
            seed_sample: Some(seed_sample),
            payload_samples,
            status,
            output_length: Some(output.len()),
            output_sha256: None,
            falsification,
        },
        validated,
    )
}

struct TransformOutput {
    output: Option<Vec<u8>>,
    work_bytes: usize,
    unresolved_on_budget: bool,
    failure: Option<String>,
}

fn apply_transform(
    payloads: &[LocatedPayload<'_>],
    seed: &[u8],
    operation_template: RelationalOperationTemplate,
    reset: RelationalCounterReset,
    max_output_bytes: usize,
    work_limit: usize,
) -> Result<TransformOutput, RelationalTransformError> {
    let Some(total_length) = payloads.iter().try_fold(0_usize, |total, payload| {
        total.checked_add(payload.bytes.len())
    }) else {
        return Ok(TransformOutput::failed("payload length overflowed"));
    };
    if total_length > max_output_bytes {
        return Ok(TransformOutput::failed(
            "payload exceeds the configured output bound",
        ));
    }
    let mut output = Vec::new();
    reserve_exact(&mut output, total_length)?;
    for payload in payloads {
        output.extend_from_slice(payload.bytes);
    }
    let operation = operation_template.sha256_counter_xor();
    let outcome = match reset {
        RelationalCounterReset::Continuous => {
            let mut work_bytes = 0_usize;
            let failure = run_transform_step(
                output.as_mut_slice(),
                seed,
                operation,
                max_output_bytes,
                work_limit,
                &mut work_bytes,
            )?;
            TransformSliceOutcome {
                work_bytes,
                failure,
            }
        }
        RelationalCounterReset::PerRecord => run_transform_per_record(
            &mut output,
            payloads,
            seed,
            operation,
            max_output_bytes,
            work_limit,
        )?,
    };
    Ok(finish_transform_output(output, outcome))
}

struct TransformSliceOutcome {
    work_bytes: usize,
    failure: Option<StepFailure>,
}

fn finish_transform_output(output: Vec<u8>, outcome: TransformSliceOutcome) -> TransformOutput {
    if let Some(failure) = outcome.failure {
        let unresolved_on_budget = matches!(failure, StepFailure::WorkBudgetExceeded { .. });
        let reason = format!("{:?}", StepStatus::Failed { error: failure });
        return TransformOutput {
            output: None,
            work_bytes: outcome.work_bytes,
            unresolved_on_budget,
            failure: Some(reason),
        };
    }
    TransformOutput {
        output: Some(output),
        work_bytes: outcome.work_bytes,
        unresolved_on_budget: false,
        failure: None,
    }
}

impl TransformOutput {
    fn failed(reason: &str) -> Self {
        Self {
            output: None,
            work_bytes: 0,
            unresolved_on_budget: false,
            failure: Some(reason.to_owned()),
        }
    }
}

fn run_transform_step(
    slice: &mut [u8],
    seed: &[u8],
    operation: RelationalSha256CounterXor,
    max_output_bytes: usize,
    work_limit: usize,
    work_bytes: &mut usize,
) -> Result<Option<StepFailure>, RelationalTransformError> {
    let outcome = derivation::run_sha256_counter_xor_in_place(
        slice,
        seed,
        operation.initial_counter,
        operation.counter_width,
        operation.counter_byte_order,
        operation.seed_order,
        max_output_bytes,
        work_limit.saturating_sub(*work_bytes),
    )?;
    *work_bytes =
        work_bytes
            .checked_add(outcome.work_bytes)
            .ok_or(RelationalTransformError::InvalidPlan(
                "relational transform work overflowed",
            ))?;
    Ok(outcome.failure)
}

fn run_transform_per_record(
    mut output: &mut [u8],
    payloads: &[LocatedPayload<'_>],
    seed: &[u8],
    operation: RelationalSha256CounterXor,
    max_output_bytes: usize,
    work_limit: usize,
) -> Result<TransformSliceOutcome, RelationalTransformError> {
    let mut work_bytes = 0_usize;
    for payload in payloads {
        let (segment, rest) = output.split_at_mut_checked(payload.bytes.len()).ok_or(
            RelationalTransformError::InvalidInput("payload output buffer length mismatched"),
        )?;
        output = rest;
        if let Some(failure) = run_transform_step(
            segment,
            seed,
            operation,
            max_output_bytes,
            work_limit,
            &mut work_bytes,
        )? {
            return Ok(TransformSliceOutcome {
                work_bytes,
                failure: Some(failure),
            });
        }
    }
    Ok(TransformSliceOutcome {
        work_bytes,
        failure: None,
    })
}

pub(super) fn transform_work_estimate(
    payloads: &[LocatedPayload<'_>],
    seed_length: usize,
    counter_width: CounterWidth,
    reset: RelationalCounterReset,
) -> Option<usize> {
    match reset {
        RelationalCounterReset::Continuous => {
            let total_length = payloads.iter().try_fold(0_usize, |total, payload| {
                total.checked_add(payload.bytes.len())
            })?;
            derivation::sha256_counter_xor_work(total_length, seed_length, counter_width)
        }
        RelationalCounterReset::PerRecord => payloads.iter().try_fold(0_usize, |total, payload| {
            total.checked_add(derivation::sha256_counter_xor_work(
                payload.bytes.len(),
                seed_length,
                counter_width,
            )?)
        }),
    }
}

fn locator_matches<'a>(
    samples: &[RelationalRecordSample<'_>],
    group: &SessionGroup,
    index: Option<&'a SelectorIndex>,
    locator: &RelationalByteRangeLocator,
) -> Result<MatchedSamples<'a>, RelationalTransformError> {
    if let Some(index) = index {
        return Ok(MatchedSamples::Slice(
            index
                .get_parts(locator.direction, locator.marker_offset, &locator.marker)
                .unwrap_or(&[]),
        ));
    }
    let mut retained = Vec::new();
    reserve_exact(&mut retained, group.sample_indices.len())?;
    for sample_index in &group.sample_indices {
        let matches = samples.get(*sample_index).is_some_and(|sample| {
            sample.context.direction == locator.direction
                && sample
                    .bytes
                    .get(locator.marker_offset..)
                    .and_then(|tail| tail.get(..locator.marker.len()))
                    == Some(locator.marker.as_slice())
        });
        if matches {
            retained.push(*sample_index);
        }
    }
    Ok(MatchedSamples::Owned(retained))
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
mod unit_tests {
    use super::*;
    use crate::{
        artifact::ArtifactValidationFormat,
        derivation::{CounterByteOrder, SeedCounterOrder},
        protocol::{Direction, MessageContext},
    };
    use std::error::Error;

    type TestResult<T = ()> = Result<T, Box<dyn Error>>;

    fn minimal_png() -> TestResult<Vec<u8>> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
        let ihdr = [0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0];
        append_png_chunk(&mut bytes, *b"IHDR", &ihdr)?;
        let idat = [
            0x78, 0x01, 0x63, 0x60, 0x60, 0x60, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01,
        ];
        append_png_chunk(&mut bytes, *b"IDAT", &idat)?;
        append_png_chunk(&mut bytes, *b"IEND", &[])?;
        Ok(bytes)
    }

    fn append_png_chunk(out: &mut Vec<u8>, kind: [u8; 4], data: &[u8]) -> TestResult {
        out.extend_from_slice(&u32::try_from(data.len())?.to_be_bytes());
        out.extend_from_slice(&kind);
        out.extend_from_slice(data);
        let mut crc_input = Vec::with_capacity(4 + data.len());
        crc_input.extend_from_slice(&kind);
        crc_input.extend_from_slice(data);
        let crc = crc32(&crc_input);
        out.extend_from_slice(&crc.to_be_bytes());
        Ok(())
    }

    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = 0xffff_ffff_u32;
        for &byte in bytes {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    fn base_rule(seed_length: Option<usize>) -> RelationalTransformRule {
        RelationalTransformRule {
            seed_locator: RelationalByteRangeLocator {
                coordinate_basis: RelationalCoordinateBasis::MessageStartV1,
                direction: Direction::FirstToSecond,
                marker_offset: 0,
                marker: vec![0x01],
                value_offset: 1,
                value_length: seed_length,
                declared_length: None,
            },
            payload_locator: RelationalByteRangeLocator {
                coordinate_basis: RelationalCoordinateBasis::MessageStartV1,
                direction: Direction::SecondToFirst,
                marker_offset: 0,
                marker: vec![0x02],
                value_offset: 1,
                value_length: None,
                declared_length: None,
            },
            operation: RelationalOperationTemplate::Sha256CounterXor(RelationalSha256CounterXor {
                initial_counter: 0,
                counter_width: CounterWidth::OneByte,
                counter_byte_order: CounterByteOrder::BigEndian,
                seed_order: SeedCounterOrder::SeedThenCounter,
            }),
            counter_reset: RelationalCounterReset::Continuous,
            parser_scope: RelationalParserScope::EachSession,
            parser_format: ArtifactValidationFormat::Png,
        }
    }

    fn session_pair<'a>(
        session: u64,
        first_sample: u64,
        seed_msg: &'a [u8],
        payload_msg: &'a [u8],
    ) -> [RelationalRecordSample<'a>; 2] {
        [
            RelationalRecordSample {
                sample: first_sample,
                context: MessageContext {
                    source: "s".to_owned(),
                    scope: "t".to_owned(),
                    session,
                    direction: Direction::FirstToSecond,
                },
                session_order: session,
                bytes: seed_msg,
            },
            RelationalRecordSample {
                sample: first_sample + 1,
                context: MessageContext {
                    source: "s".to_owned(),
                    scope: "t".to_owned(),
                    session,
                    direction: Direction::SecondToFirst,
                },
                session_order: session,
                bytes: payload_msg,
            },
        ]
    }

    #[test]
    fn locate_seed_rejects_missing_length_and_over_limit_in_session_eval() -> TestResult {
        let seed_msg = [0x01, 0xaa, 0xbb, 0xcc, 0xdd];
        let payload_msg = [0x02, 0x11, 0x22, 0x33, 0x44];
        let samples = session_pair(1, 1, &seed_msg, &payload_msg);
        let limits = RelationalTransformLimits {
            max_seed_bytes: 2,
            ..RelationalTransformLimits::default()
        };
        let groups = group_sessions(&samples, limits, &mut || Ok(()))?;

        let missing_len_rule = base_rule(None);
        let mut work = 0;
        let split = evaluate_split(
            &samples,
            &groups,
            None,
            &missing_len_rule,
            limits,
            &mut work,
            false,
            SplitHashMode::Always,
        )?;
        assert_eq!(split.fit.status, RelationalFitStatus::Contradicted);
        assert_eq!(
            split
                .fit
                .checks
                .first()
                .and_then(|c| c.falsification.clone()),
            Some(RelationalFalsification::SeedRangeUnavailable)
        );

        let over_limit_rule = base_rule(Some(4));
        let split = evaluate_split(
            &samples,
            &groups,
            None,
            &over_limit_rule,
            limits,
            &mut work,
            false,
            SplitHashMode::Always,
        )?;
        assert_eq!(split.fit.status, RelationalFitStatus::Contradicted);
        assert_eq!(
            split
                .fit
                .checks
                .first()
                .and_then(|c| c.falsification.clone()),
            Some(RelationalFalsification::SeedRangeUnavailable)
        );
        Ok(())
    }

    #[test]
    fn deferred_hashing_skips_all_rejected_and_backfills_when_supported() -> TestResult {
        let seed_a = [0x01, 0x10, 0x20, 0x30, 0x40];
        let seed_b = [0x01, 0x50, 0x60, 0x70, 0x80];
        let bad_payload = [0x02, 0xde, 0xad, 0xbe, 0xef];
        let png = minimal_png()?;
        let encoded_png = derivation::preview_sha256_counter_xor(
            &png,
            seed_b.get(1..).ok_or("missing seed bytes")?,
            0,
            CounterWidth::OneByte,
            CounterByteOrder::BigEndian,
            SeedCounterOrder::SeedThenCounter,
        )
        .map_err(|_| "preview transform failed")?;
        let mut good_payload = vec![0x02];
        good_payload.extend_from_slice(&encoded_png);

        let rule = base_rule(Some(4));
        let limits = RelationalTransformLimits::default();

        // Session 1 alone fails: deferred mode skips hashing
        let only_bad = session_pair(1, 1, &seed_a, &bad_payload).to_vec();
        let groups_bad = group_sessions(&only_bad, limits, &mut || Ok(()))?;
        let mut work = 0;
        let eval_bad = evaluate_split(
            &only_bad,
            &groups_bad,
            None,
            &rule,
            limits,
            &mut work,
            false,
            SplitHashMode::DeferUntilSupported,
        )?;
        assert_eq!(eval_bad.fit.supported_sessions, []);
        assert_eq!(
            eval_bad
                .fit
                .checks
                .first()
                .and_then(|check| check.output_sha256.as_deref()),
            None
        );

        // Session 1 fails, session 2 succeeds: both checks receive exact output_sha256
        let mut mixed = only_bad;
        mixed.extend(session_pair(2, 3, &seed_b, &good_payload));
        let groups_mixed = group_sessions(&mixed, limits, &mut || Ok(()))?;
        let mut work = 0;
        let eval_mixed = evaluate_split(
            &mixed,
            &groups_mixed,
            None,
            &rule,
            limits,
            &mut work,
            false,
            SplitHashMode::DeferUntilSupported,
        )?;
        assert_eq!(eval_mixed.fit.supported_sessions.len(), 1);
        assert!(
            eval_mixed
                .fit
                .checks
                .first()
                .is_some_and(|check| check.output_sha256.is_some())
        );
        assert_eq!(
            eval_mixed
                .fit
                .checks
                .get(1)
                .and_then(|check| check.output_sha256.as_deref()),
            Some(sha256(&png).as_str())
        );
        Ok(())
    }
}
