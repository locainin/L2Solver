use super::super::super::model::{
    RelationalCounterReset, RelationalRecordSample, RelationalSha256CounterXor,
    RelationalTransformError, RelationalTransformLimits, RelationalTransformRule,
};
use super::super::{
    input::SessionGroup,
    prefix_cache::{PrefixSelectionIdentity, PrefixSessionSelection},
};
use super::locate::{LocatedPayload, LocatedSeed, replay_payloads, replay_seed, reserve_exact};
use crate::derivation::{self, CounterWidth};

pub(in crate::protocol::relational::search) struct PrefixProbeMessage<'a> {
    pub(in crate::protocol::relational::search) sample: u64,
    pub(in crate::protocol::relational::search) context: crate::protocol::MessageContext,
    pub(in crate::protocol::relational::search) source_range: crate::protocol::ByteRange,
    pub(in crate::protocol::relational::search) input: &'a [u8],
    pub(in crate::protocol::relational::search) output: Vec<u8>,
}

pub(in crate::protocol::relational::search) struct PrefixProbeOutput<'a> {
    pub(in crate::protocol::relational::search) messages: Vec<PrefixProbeMessage<'a>>,
    pub(in crate::protocol::relational::search) work_bytes: usize,
}

pub(in crate::protocol::relational::search) struct PreparedPrefixDiscovery<'a> {
    discovery: Vec<PreparedPrefixSession<'a>>,
    common_prefix_length: usize,
    operation: RelationalSha256CounterXor,
    selection_identity: Option<PrefixSelectionIdentity>,
}

pub(in crate::protocol::relational::search) struct ReadyPrefixDiscovery<'a> {
    prepared: PreparedPrefixDiscovery<'a>,
    transform_work_bytes: usize,
}

// A rejected rule and an unavailable ordering probe have different coverage meanings
pub(in crate::protocol::relational::search) enum PrefixPreparation<T> {
    Ready(T),
    Contradicted,
    NotApplicable,
}

pub(in crate::protocol::relational::search) enum PrefixAdmission<T> {
    Ready(T),
    WorkLimited,
}

impl<'a> PreparedPrefixDiscovery<'a> {
    pub(in crate::protocol::relational::search) const fn take_selection_identity(
        &mut self,
    ) -> Option<PrefixSelectionIdentity> {
        self.selection_identity.take()
    }

    pub(in crate::protocol::relational::search) const fn operation(
        &self,
    ) -> RelationalSha256CounterXor {
        self.operation
    }

    pub(in crate::protocol::relational::search) fn within_work_limit(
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

/// Resolve the rule's training selections and operation-dependent capacity checks
pub(in crate::protocol::relational::search) fn prepare_candidate_prefix<'a>(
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
pub(in crate::protocol::relational::search) fn transform_prepared_prefix<'a>(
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
