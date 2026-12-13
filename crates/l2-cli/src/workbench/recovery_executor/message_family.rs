//! Shared resource limits and helpers for source-backed message-family discovery

use super::{RecoveryExecutionError, RecoveryStage};
use l2_workbench::protocol::{
    DEFAULT_MAX_FAMILY_RANGES, DEFAULT_MAX_FAMILY_REPORT_BYTES, DEFAULT_MAX_FAMILY_SAMPLES,
    Direction, MAX_MESSAGE_BYTES, MAX_PROTOCOL_BYTES, MessageContext, MessageFamilyLimits,
    MessageFamilyReport, MessageSample, RecordSchemaProposalLimits,
};
use serde_json::{Value, json};
use std::io;

pub(super) const MAX_SELECTORS: usize = 8;
pub(super) const MAX_VALUES: usize = 4;
pub(super) const MAX_WORK_UNITS: usize = 1_000_000;

pub(super) fn limits(base: RecordSchemaProposalLimits, work_limit: usize) -> MessageFamilyLimits {
    let input_limit = base.discovery.record_limits.max_input_bytes;
    MessageFamilyLimits {
        max_samples: DEFAULT_MAX_FAMILY_SAMPLES,
        // The record allowance covers all messages while this limit covers one
        max_message_bytes: input_limit.min(MAX_MESSAGE_BYTES),
        max_total_bytes: input_limit.min(MAX_PROTOCOL_BYTES),
        max_selector_offset: base.max_field_offset.min(15),
        max_selector_width: 4,
        min_training_sessions_per_family: 2,
        // The range limit counts each requested sample and range pair
        max_candidate_ranges: DEFAULT_MAX_FAMILY_RANGES,
        max_selectors: MAX_SELECTORS,
        max_families_per_selector: MAX_VALUES,
        max_work_units: work_limit.min(MAX_WORK_UNITS),
        max_report_bytes: DEFAULT_MAX_FAMILY_REPORT_BYTES / 2,
    }
}

pub(super) fn reserve_exact_vec<T>(
    len: usize,
    stage: RecoveryStage,
    message: &'static str,
) -> Result<Vec<T>, RecoveryExecutionError> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(len)
        .map_err(|source| RecoveryExecutionError::Operational {
            stage,
            source: Box::new(io::Error::other(format!("{message}: {source}"))),
        })?;
    Ok(values)
}

pub(super) fn training_sample_ids(
    messages: &[MessageSample<'_>],
    is_training_session: impl Fn(u64) -> bool,
) -> Vec<u64> {
    messages
        .iter()
        .filter(|sample| {
            sample
                .context
                .as_ref()
                .is_some_and(|context| is_training_session(context.session))
        })
        .map(|sample| sample.sample)
        .collect()
}

pub(super) fn has_unassigned_messages(report: &MessageFamilyReport) -> bool {
    (report.samples_seen > 0 && report.selectors.is_empty())
        || report.omitted_candidate_ranges > 0
        || report.omitted_report_budget_ranges > 0
        || report.omitted_selectors > 0
        || report.observation_coverage.omitted_samples > 0
        || report
            .selectors
            .iter()
            .any(|selector| !selector.unassigned.is_empty() || selector.omitted_families > 0)
}

pub(super) const fn direction_name(direction: Direction) -> &'static str {
    match direction {
        Direction::FirstToSecond => "first_to_second",
        Direction::SecondToFirst => "second_to_first",
    }
}

pub(super) fn cohort_details(source: &str, scope: &str, direction: Direction) -> Value {
    json!({
        "source": source,
        "scope": scope,
        "direction": direction_name(direction),
    })
}

pub(super) fn context_details(context: Option<&MessageContext>) -> Value {
    context.map_or(Value::Null, |context| {
        json!({
            "source": context.source,
            "scope": context.scope,
            "session": context.session,
            "direction": direction_name(context.direction),
        })
    })
}

pub(super) fn encode_hex(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(encoded, "{byte:02x}");
    }
    encoded
}
