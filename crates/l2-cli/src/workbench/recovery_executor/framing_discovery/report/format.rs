use super::execute::{FramingDiscoveryContext, NativeHttpCoverageReceipt, framing_operational};
use crate::workbench::recovery_executor::{
    RecoveryExecutionError, RecoveryStage, framing_discovery::input::FramingInput,
};
use l2_workbench::{
    evidence::EvidenceStatus,
    protocol::{
        BoundaryAliasGroup, BoundaryCandidate, BoundaryExtractionReport, BoundaryStatus, ByteRange,
        Direction, FramingBootstrapReport, FramingBootstrapRunReport, FramingKind, HoldoutBasis,
        MessageContext, ProtocolLimits,
    },
};
use serde::{Serialize, Serializer, ser::SerializeMap};
use serde_json::{Value, json};
use std::io::{self, Write};

const REPORT_VERSION: u16 = 1;
const SCOPE_REASON: &str = "Complete native HTTP message ranges exclude only the covered source bytes from unknown-wire relational discovery; an entire raw run is excluded only when those ranges cover every observed byte";
const FRAME_RANGE_RULE: &str = "A source-framed range is excluded only when complete native HTTP message ranges cover the full frame range";

// Every struct below lists fields in exact alphabetical key order so direct
// serialization emits byte-identical JSON to `serde_json::to_vec(&json!(...))`
// without constructing an intermediate `Value` DOM or re-parsing with `canonicalize_json`

#[derive(Serialize)]
struct CanonicalByteRange {
    end: usize,
    start: usize,
}

impl From<ByteRange> for CanonicalByteRange {
    fn from(range: ByteRange) -> Self {
        Self {
            end: range.end,
            start: range.start,
        }
    }
}

struct CanonicalFramingKind<'a>(&'a FramingKind);

impl Serialize for CanonicalFramingKind<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match *self.0 {
            FramingKind::Delimiter { byte } => {
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry("byte", &byte)?;
                map.serialize_entry("kind", "delimiter")?;
                map.end()
            }
            FramingKind::FixedSize { bytes } => {
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry("bytes", &bytes)?;
                map.serialize_entry("kind", "fixed_size")?;
                map.end()
            }
            FramingKind::LengthPrefix {
                offset,
                width,
                byte_order,
                meaning,
            } => {
                let mut map = serializer.serialize_map(Some(5))?;
                map.serialize_entry("byte_order", &byte_order)?;
                map.serialize_entry("kind", "length_prefix")?;
                map.serialize_entry("meaning", &meaning)?;
                map.serialize_entry("offset", &offset)?;
                map.serialize_entry("width", &width)?;
                map.end()
            }
        }
    }
}

struct CanonicalFramingKindSlice<'a>(&'a [FramingKind]);

impl Serialize for CanonicalFramingKindSlice<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(CanonicalFramingKind))
    }
}

struct CanonicalByteRangeSlice<'a>(&'a [ByteRange]);

impl Serialize for CanonicalByteRangeSlice<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().copied().map(CanonicalByteRange::from))
    }
}

#[derive(Serialize)]
struct CanonicalMessageContext<'a> {
    direction: Direction,
    scope: &'a str,
    session: u64,
    source: &'a str,
}

impl<'a> From<&'a MessageContext> for CanonicalMessageContext<'a> {
    fn from(ctx: &'a MessageContext) -> Self {
        Self {
            direction: ctx.direction,
            scope: &ctx.scope,
            session: ctx.session,
            source: &ctx.source,
        }
    }
}

#[expect(
    clippy::struct_field_names,
    reason = "Field names match the serialized ProtocolLimits wire schema in alphabetical order"
)]
#[derive(Serialize)]
struct CanonicalProtocolLimits {
    max_candidates: usize,
    max_message_bytes: usize,
    max_prefix_offset: usize,
    max_report_bytes: usize,
    max_retained_frames: usize,
    max_run_bytes: usize,
    max_samples: usize,
    max_total_bytes: usize,
}

impl From<ProtocolLimits> for CanonicalProtocolLimits {
    fn from(limits: ProtocolLimits) -> Self {
        Self {
            max_candidates: limits.max_candidates,
            max_message_bytes: limits.max_message_bytes,
            max_prefix_offset: limits.max_prefix_offset,
            max_report_bytes: limits.max_report_bytes,
            max_retained_frames: limits.max_retained_frames,
            max_run_bytes: limits.max_run_bytes,
            max_samples: limits.max_samples,
            max_total_bytes: limits.max_total_bytes,
        }
    }
}

#[derive(Serialize)]
struct CanonicalBoundaryCandidate<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    additional_fixed_frames: Option<usize>,
    #[serde(skip_serializing_if = "str::is_empty")]
    additional_lengths_uleb128_hex: &'a str,
    frame_count: usize,
    frames: CanonicalByteRangeSlice<'a>,
    issue_offset: Option<usize>,
    kind: CanonicalFramingKind<'a>,
    omitted_frames: usize,
    status: BoundaryStatus,
    trailing: Option<CanonicalByteRange>,
}

impl<'a> From<&'a BoundaryCandidate> for CanonicalBoundaryCandidate<'a> {
    fn from(candidate: &'a BoundaryCandidate) -> Self {
        Self {
            additional_fixed_frames: candidate.additional_fixed_frames,
            additional_lengths_uleb128_hex: &candidate.additional_lengths_uleb128_hex,
            frame_count: candidate.frame_count,
            frames: CanonicalByteRangeSlice(&candidate.frames),
            issue_offset: candidate.issue_offset,
            kind: CanonicalFramingKind(&candidate.kind),
            omitted_frames: candidate.omitted_frames,
            status: candidate.status,
            trailing: candidate.trailing.map(CanonicalByteRange::from),
        }
    }
}

struct CanonicalCandidateSlice<'a>(&'a [BoundaryCandidate]);

impl Serialize for CanonicalCandidateSlice<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(CanonicalBoundaryCandidate::from))
    }
}

#[derive(Serialize)]
struct CanonicalBoundaryExtractionReport<'a> {
    aliases: &'a [BoundaryAliasGroup],
    candidates: CanonicalCandidateSlice<'a>,
    context: Option<CanonicalMessageContext<'a>>,
    evaluated_candidates: usize,
    limitations: &'a [&'static str],
    next_observation: &'static str,
    omitted_alias_candidates: usize,
    omitted_candidate_details: usize,
    omitted_candidates: usize,
    prefix_offset_limit: usize,
    report_details_complete: bool,
    sample: u64,
    search_exhaustive_within_plan: bool,
}

impl<'a> From<&'a BoundaryExtractionReport> for CanonicalBoundaryExtractionReport<'a> {
    fn from(report: &'a BoundaryExtractionReport) -> Self {
        Self {
            aliases: &report.aliases,
            candidates: CanonicalCandidateSlice(&report.candidates),
            context: report.context.as_ref().map(CanonicalMessageContext::from),
            evaluated_candidates: report.evaluated_candidates,
            limitations: &report.limitations,
            next_observation: report.next_observation,
            omitted_alias_candidates: report.omitted_alias_candidates,
            omitted_candidate_details: report.omitted_candidate_details,
            omitted_candidates: report.omitted_candidates,
            prefix_offset_limit: report.prefix_offset_limit,
            report_details_complete: report.report_details_complete,
            sample: report.sample,
            search_exhaustive_within_plan: report.search_exhaustive_within_plan,
        }
    }
}

#[derive(Serialize)]
struct CanonicalBootstrapRunReport<'a> {
    boundaries: CanonicalBoundaryExtractionReport<'a>,
    candidate_generation_omissions: Option<usize>,
}

struct CanonicalBootstrapRunSlice<'a>(&'a [FramingBootstrapRunReport]);

impl Serialize for CanonicalBootstrapRunSlice<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(|run| CanonicalBootstrapRunReport {
            boundaries: CanonicalBoundaryExtractionReport::from(&run.boundaries),
            candidate_generation_omissions: run.candidate_generation_omissions,
        }))
    }
}

#[derive(Serialize)]
struct CanonicalBootstrapReport<'a> {
    discovery: CanonicalBootstrapRunSlice<'a>,
    discovery_samples: &'a [u64],
    holdout: CanonicalBootstrapRunSlice<'a>,
    holdout_samples: &'a [u64],
    hypotheses: CanonicalFramingKindSlice<'a>,
    limitations: &'a [&'static str],
    omitted_alias_candidates: usize,
    omitted_candidate_details: usize,
    omitted_candidates: usize,
    omitted_hypothesis_details: usize,
    prefix_offset_limit: usize,
    report_details_complete: bool,
    search_exhaustive_within_plan: bool,
    split_basis: HoldoutBasis,
    validation_basis: l2_workbench::protocol::FramingValidationBasis,
}

impl<'a> From<&'a FramingBootstrapReport> for CanonicalBootstrapReport<'a> {
    fn from(report: &'a FramingBootstrapReport) -> Self {
        Self {
            discovery: CanonicalBootstrapRunSlice(&report.discovery),
            discovery_samples: &report.discovery_samples,
            holdout: CanonicalBootstrapRunSlice(&report.holdout),
            holdout_samples: &report.holdout_samples,
            hypotheses: CanonicalFramingKindSlice(&report.hypotheses),
            limitations: &report.limitations,
            omitted_alias_candidates: report.omitted_alias_candidates,
            omitted_candidate_details: report.omitted_candidate_details,
            omitted_candidates: report.omitted_candidates,
            omitted_hypothesis_details: report.omitted_hypothesis_details,
            prefix_offset_limit: report.prefix_offset_limit,
            report_details_complete: report.report_details_complete,
            search_exhaustive_within_plan: report.search_exhaustive_within_plan,
            split_basis: report.split_basis,
            validation_basis: report.validation_basis,
        }
    }
}

#[derive(Serialize)]
struct InputRunAncestry {
    direction_contains_status: EvidenceStatus,
    direction_node_id: u64,
    episode_contains_status: EvidenceStatus,
    episode_node_id: u64,
}

#[derive(Serialize)]
struct InputRunEntry<'a> {
    ancestry: InputRunAncestry,
    blob_id: &'a str,
    byte_length: usize,
    context: CanonicalMessageContext<'a>,
    end_observed: bool,
    node_id: u64,
    start_known: bool,
    stream_offset: usize,
}

struct InputGeneration<'a>(Option<&'a str>);

impl Serialize for InputGeneration<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if let Some(ancestry_id) = self.0 {
            let mut map = serializer.serialize_map(Some(2))?;
            map.serialize_entry("ancestry_id", ancestry_id)?;
            map.serialize_entry("kind", "transformed_stream")?;
            map.end()
        } else {
            let mut map = serializer.serialize_map(Some(1))?;
            map.serialize_entry("kind", "tcp_materialized_stream")?;
            map.end()
        }
    }
}

#[derive(Serialize)]
struct CohortRef<'a> {
    direction: Direction,
    endpoint_pair: &'a str,
    scope: &'a str,
}

#[derive(Serialize)]
struct CanonicalCoverageReceipt<'a> {
    application_checks_node_id: u64,
    fully_covers_observed_run: bool,
    input_run_node_id: u64,
    message_candidate_node_ids: &'a [u64],
}

struct CanonicalCoverageReceiptSlice<'a>(&'a [NativeHttpCoverageReceipt]);

impl Serialize for CanonicalCoverageReceiptSlice<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(|receipt| CanonicalCoverageReceipt {
            application_checks_node_id: receipt.application_checks_node_id,
            fully_covers_observed_run: receipt.fully_covers_observed_run,
            input_run_node_id: receipt.input_run_node_id,
            message_candidate_node_ids: &receipt.message_candidate_node_ids,
        }))
    }
}

#[derive(Serialize)]
struct RelationalScopeRef<'a> {
    end_observed_required: bool,
    frame_range_rule: &'static str,
    native_http_coverage_receipts: CanonicalCoverageReceiptSlice<'a>,
    scope_reason: &'static str,
    unparsed_ranges_remain_eligible: bool,
}

#[derive(Serialize)]
struct FullFramingReport<'a> {
    bootstrap: Option<CanonicalBootstrapReport<'a>>,
    case_scope: &'static str,
    cohort: CohortRef<'a>,
    input_generation: InputGeneration<'a>,
    input_runs: Vec<InputRunEntry<'a>>,
    protocol_limits: CanonicalProtocolLimits,
    source_id: &'a str,
    unknown_wire_relational_scope: RelationalScopeRef<'a>,
    version: u16,
    work_bound_bytes: usize,
}

struct BoundedJsonVec {
    bytes: Vec<u8>,
    maximum: usize,
    exceeded: bool,
}

impl BoundedJsonVec {
    fn new(maximum: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(maximum.min(64 * 1024)),
            maximum,
            exceeded: false,
        }
    }
}

impl Write for BoundedJsonVec {
    fn write(&mut self, chunk: &[u8]) -> io::Result<usize> {
        let Some(next) = self.bytes.len().checked_add(chunk.len()) else {
            self.exceeded = true;
            return Err(io::Error::other("framing report exceeds limit"));
        };
        if next > self.maximum {
            self.exceeded = true;
            return Err(io::Error::other("framing report exceeds limit"));
        }
        self.bytes.extend_from_slice(chunk);
        Ok(chunk.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Serialize the framing report directly in canonical key order without building an intermediate DOM
pub(super) fn build_bounded_framing_report(
    context: &FramingDiscoveryContext,
    runs: &[FramingInput],
    requested_work: usize,
    limits: ProtocolLimits,
    bootstrap: Option<&FramingBootstrapReport>,
    maximum: usize,
) -> Result<(Vec<u8>, bool), RecoveryExecutionError> {
    let input_runs = runs
        .iter()
        .map(|input| InputRunEntry {
            ancestry: InputRunAncestry {
                direction_contains_status: input.direction_contains_status,
                direction_node_id: input.direction_node_id,
                episode_contains_status: input.episode_contains_status,
                episode_node_id: input.episode_node_id,
            },
            blob_id: &input.blob_id,
            byte_length: input.byte_length,
            context: CanonicalMessageContext::from(&input.context),
            end_observed: input.end_observed,
            node_id: input.node_id,
            start_known: input.start_known,
            stream_offset: input.stream_offset,
        })
        .collect::<Vec<_>>();
    let report = FullFramingReport {
        bootstrap: bootstrap.map(CanonicalBootstrapReport::from),
        case_scope: "current_case",
        cohort: CohortRef {
            direction: context.direction,
            endpoint_pair: &context.endpoint_pair,
            scope: &context.scope,
        },
        input_generation: InputGeneration(context.ancestry_id.as_deref()),
        input_runs,
        protocol_limits: CanonicalProtocolLimits::from(limits),
        source_id: &context.source_id,
        unknown_wire_relational_scope: RelationalScopeRef {
            end_observed_required: false,
            frame_range_rule: FRAME_RANGE_RULE,
            native_http_coverage_receipts: CanonicalCoverageReceiptSlice(
                &context.native_http_coverage_receipts,
            ),
            scope_reason: SCOPE_REASON,
            unparsed_ranges_remain_eligible: true,
        },
        version: REPORT_VERSION,
        work_bound_bytes: requested_work,
    };
    let mut writer = BoundedJsonVec::new(maximum);
    match serde_json::to_writer(&mut writer, &report) {
        Ok(()) => return Ok((writer.bytes, false)),
        Err(_) if writer.exceeded => {}
        Err(error) => return Err(framing_operational(error)),
    }
    let fallback_value = build_framing_report(context, runs, requested_work, limits, None);
    let counts = omitted_report_counts_direct(runs.len(), bootstrap)?;
    let compact = serialize_report(&compact_report(&fallback_value, bootstrap, counts))?;
    if compact.len() <= maximum {
        return Ok((compact, true));
    }
    let minimal = serialize_report(&minimal_report(&fallback_value, bootstrap, counts))?;
    if minimal.len() > maximum {
        return Err(RecoveryExecutionError::Operational {
            stage: RecoveryStage::FramingDiscovery,
            source: "minimum framing report exceeds configured report limit".into(),
        });
    }
    Ok((minimal, true))
}

fn omitted_report_counts_direct(
    input_runs: usize,
    bootstrap: Option<&FramingBootstrapReport>,
) -> Result<OmittedReportCounts, RecoveryExecutionError> {
    let (boundary_runs, sample_ids) = match bootstrap {
        Some(report) => {
            let boundary_runs = report
                .discovery
                .len()
                .checked_add(report.holdout.len())
                .ok_or_else(report_count_overflow)?;
            let sample_ids = report
                .discovery_samples
                .len()
                .checked_add(report.holdout_samples.len())
                .ok_or_else(report_count_overflow)?;
            (boundary_runs, sample_ids)
        }
        None => (0, 0),
    };
    Ok(OmittedReportCounts {
        input_runs,
        boundary_runs,
        sample_ids,
    })
}

fn build_framing_report(
    context: &FramingDiscoveryContext,
    runs: &[FramingInput],
    requested_work: usize,
    limits: ProtocolLimits,
    bootstrap: Option<&FramingBootstrapReport>,
) -> Value {
    let input_runs = runs
        .iter()
        .map(|input| {
            json!({
                "node_id": input.node_id,
                "blob_id": input.blob_id,
                "context": input.context,
                "ancestry": {
                    "direction_node_id": input.direction_node_id,
                    "direction_contains_status": input.direction_contains_status,
                    "episode_node_id": input.episode_node_id,
                    "episode_contains_status": input.episode_contains_status,
                },
                "stream_offset": input.stream_offset,
                "byte_length": input.byte_length,
                "start_known": input.start_known,
                "end_observed": input.end_observed,
            })
        })
        .collect::<Vec<_>>();
    json!({
        "version": REPORT_VERSION,
        "case_scope": "current_case",
        "source_id": context.source_id,
        "input_generation": context.ancestry_id.as_deref().map_or_else(
            || json!({"kind":"tcp_materialized_stream"}),
            |ancestry_id| json!({"kind":"transformed_stream", "ancestry_id":ancestry_id}),
        ),
        "cohort": {
            "scope": context.scope,
            "endpoint_pair": context.endpoint_pair,
            "direction": context.direction,
        },
        "protocol_limits": limits,
        "input_runs": input_runs,
        "unknown_wire_relational_scope": {
            "native_http_coverage_receipts": context.native_http_coverage_receipts,
            "scope_reason": "Complete native HTTP message ranges exclude only the covered source bytes from unknown-wire relational discovery; an entire raw run is excluded only when those ranges cover every observed byte",
            "frame_range_rule": "A source-framed range is excluded only when complete native HTTP message ranges cover the full frame range",
            "end_observed_required": false,
            "unparsed_ranges_remain_eligible": true,
        },
        "bootstrap": bootstrap,
        "work_bound_bytes": requested_work,
    })
}

#[cfg(test)]
pub(in crate::workbench::recovery_executor) fn bounded_report_bytes(
    full_report: &Value,
    bootstrap: Option<&FramingBootstrapReport>,
    maximum: usize,
) -> Result<(Vec<u8>, bool), RecoveryExecutionError> {
    let full = serialize_report(full_report)?;
    if full.len() <= maximum {
        return Ok((full, false));
    }
    let counts = omitted_report_counts(full_report, bootstrap)?;
    let compact = serialize_report(&compact_report(full_report, bootstrap, counts))?;
    if compact.len() <= maximum {
        return Ok((compact, true));
    }
    let minimal = serialize_report(&minimal_report(full_report, bootstrap, counts))?;
    if minimal.len() > maximum {
        return Err(RecoveryExecutionError::Operational {
            stage: RecoveryStage::FramingDiscovery,
            source: "minimum framing report exceeds configured report limit".into(),
        });
    }
    Ok((minimal, true))
}

#[derive(Clone, Copy)]
struct OmittedReportCounts {
    input_runs: usize,
    boundary_runs: usize,
    sample_ids: usize,
}

#[cfg(test)]
fn omitted_report_counts(
    full_report: &Value,
    bootstrap: Option<&FramingBootstrapReport>,
) -> Result<OmittedReportCounts, RecoveryExecutionError> {
    let input_runs = full_report
        .get("input_runs")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let (boundary_runs, sample_ids) = match bootstrap {
        Some(report) => {
            let boundary_runs = report
                .discovery
                .len()
                .checked_add(report.holdout.len())
                .ok_or_else(report_count_overflow)?;
            let sample_ids = report
                .discovery_samples
                .len()
                .checked_add(report.holdout_samples.len())
                .ok_or_else(report_count_overflow)?;
            (boundary_runs, sample_ids)
        }
        None => (0, 0),
    };
    Ok(OmittedReportCounts {
        input_runs,
        boundary_runs,
        sample_ids,
    })
}

fn report_count_overflow() -> RecoveryExecutionError {
    RecoveryExecutionError::InvalidPolicy(
        "framing report detail counts exceed this platform's address space".to_owned(),
    )
}

fn compact_report(
    full_report: &Value,
    bootstrap: Option<&FramingBootstrapReport>,
    counts: OmittedReportCounts,
) -> Value {
    json!({
        "version": REPORT_VERSION,
        "case_scope": value_field(full_report, "case_scope"),
        "source_id": value_field(full_report, "source_id"),
        "cohort": value_field(full_report, "cohort"),
        "unknown_wire_relational_scope": value_field(full_report, "unknown_wire_relational_scope"),
        "protocol_limits": value_field(full_report, "protocol_limits"),
        "input_run_count": counts.input_runs,
        "input_run_details_omitted": counts.input_runs,
        "bootstrap_summary": bootstrap.map(|report| json!({
            "hypothesis_count": report.hypotheses.len(),
            "hypotheses_omitted": report.hypotheses.len(),
            "discovery_run_count": report.discovery_samples.len(),
            "holdout_run_count": report.holdout_samples.len(),
            "boundary_details_omitted": counts.boundary_runs,
            "sample_ids_omitted": counts.sample_ids,
            "limitations_omitted": report.limitations.len(),
            "prefix_offset_limit": report.prefix_offset_limit,
            "split_basis": report.split_basis,
            "validation_basis": report.validation_basis,
            "omitted_candidates": report.omitted_candidates,
            "omitted_hypothesis_details": report.omitted_hypothesis_details,
            "omitted_candidate_details": report.omitted_candidate_details,
            "omitted_alias_candidates": report.omitted_alias_candidates,
            "search_exhaustive_within_plan": report.search_exhaustive_within_plan,
            "report_details_complete": report.report_details_complete,
        })),
        "report_truncated": true,
        "work_bound_bytes": value_field(full_report, "work_bound_bytes"),
    })
}

fn minimal_report(
    full_report: &Value,
    bootstrap: Option<&FramingBootstrapReport>,
    counts: OmittedReportCounts,
) -> Value {
    json!({
        "version": REPORT_VERSION,
        "case_scope": "current_case",
        "source_id": value_field(full_report, "source_id"),
        "cohort": value_field(full_report, "cohort"),
        "unknown_wire_relational_scope": value_field(full_report, "unknown_wire_relational_scope"),
        "input_run_count": counts.input_runs,
        "input_run_details_omitted": counts.input_runs,
        "protocol_limits_omitted": true,
        "bootstrap_details_omitted": bootstrap.is_some(),
        "bootstrap_hypotheses_omitted": bootstrap.map_or(0, |report| report.hypotheses.len()),
        "bootstrap_run_details_omitted": counts.boundary_runs,
        "bootstrap_sample_ids_omitted": counts.sample_ids,
        "bootstrap_limitations_omitted": bootstrap.map_or(0, |report| report.limitations.len()),
        "bootstrap_prefix_offset_limit_omitted": bootstrap.is_some(),
        "bootstrap_omitted_candidates": bootstrap.map_or(0, |report| report.omitted_candidates),
        "bootstrap_omitted_hypothesis_details": bootstrap.map_or(0, |report| report.omitted_hypothesis_details),
        "bootstrap_omitted_candidate_details": bootstrap.map_or(0, |report| report.omitted_candidate_details),
        "bootstrap_omitted_alias_candidates": bootstrap.map_or(0, |report| report.omitted_alias_candidates),
        "bootstrap_search_exhaustive_within_plan": bootstrap.map(|report| report.search_exhaustive_within_plan),
        "bootstrap_report_details_complete": bootstrap.map(|report| report.report_details_complete),
        "report_truncated": true,
        "work_bound_bytes": value_field(full_report, "work_bound_bytes"),
    })
}

fn serialize_report(value: &Value) -> Result<Vec<u8>, RecoveryExecutionError> {
    serde_json::to_vec(value).map_err(framing_operational)
}

fn value_field(value: &Value, field: &str) -> Value {
    value.get(field).cloned().unwrap_or(Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;
    use l2_workbench::protocol::{ByteOrder, FramingValidationBasis, LengthMeaning};

    #[expect(
        clippy::too_many_lines,
        reason = "Constructs a full fixture exercising every FramingBootstrapReport field variant"
    )]
    #[test]
    fn direct_canonical_report_matches_value_dom_byte_for_byte() -> Result<(), Box<dyn std::error::Error>>
    {
        let context = FramingDiscoveryContext {
            source_id: "src-1".to_owned(),
            scope: "scope-a".to_owned(),
            endpoint_pair: "10.0.0.1:80<->10.0.0.2:1234".to_owned(),
            direction: Direction::FirstToSecond,
            native_http_coverage_receipts: vec![NativeHttpCoverageReceipt {
                input_run_node_id: 10,
                application_checks_node_id: 11,
                message_candidate_node_ids: vec![12, 13],
                fully_covers_observed_run: false,
            }],
            inputs: Vec::new(),
            parents: Vec::new(),
            ancestry_id: Some("anc-42".to_owned()),
        };
        let runs = vec![FramingInput {
            source_id: "src-1".to_owned(),
            node_id: 10,
            blob_id: "sha256:00".to_owned(),
            context: MessageContext {
                source: "src-1".to_owned(),
                scope: "scope-a".to_owned(),
                session: 1,
                direction: Direction::FirstToSecond,
            },
            direction_node_id: 2,
            direction_contains_status: EvidenceStatus::Observed,
            episode_node_id: 1,
            episode_contains_status: EvidenceStatus::Observed,
            session_order: 0,
            stream_offset: 0,
            byte_length: 16,
            start_known: true,
            end_observed: true,
        }];
        let bootstrap = FramingBootstrapReport {
            hypotheses: vec![
                FramingKind::Delimiter { byte: 0x0a },
                FramingKind::FixedSize { bytes: 4 },
                FramingKind::LengthPrefix {
                    offset: 0,
                    width: 2,
                    byte_order: ByteOrder::BigEndian,
                    meaning: LengthMeaning::WholeMessage,
                },
            ],
            discovery: vec![FramingBootstrapRunReport {
                boundaries: BoundaryExtractionReport {
                    sample: 10,
                    context: Some(runs.first().ok_or("missing run")?.context.clone()),
                    candidates: vec![BoundaryCandidate {
                        kind: FramingKind::FixedSize { bytes: 4 },
                        frames: vec![
                            ByteRange { start: 0, end: 4 },
                            ByteRange { start: 4, end: 8 },
                        ],
                        additional_lengths_uleb128_hex: "0404".to_owned(),
                        additional_fixed_frames: Some(2),
                        frame_count: 4,
                        omitted_frames: 0,
                        trailing: Some(ByteRange { start: 8, end: 10 }),
                        status: BoundaryStatus::IncompleteTail,
                        issue_offset: Some(8),
                    }],
                    omitted_candidates: 0,
                    evaluated_candidates: 3,
                    omitted_candidate_details: 0,
                    omitted_alias_candidates: 0,
                    prefix_offset_limit: 8,
                    search_exhaustive_within_plan: true,
                    report_details_complete: true,
                    aliases: vec![BoundaryAliasGroup {
                        candidate_indices: vec![0, 1],
                    }],
                    next_observation: "next",
                    limitations: vec!["lim"],
                },
                candidate_generation_omissions: Some(0),
            }],
            holdout: Vec::new(),
            discovery_samples: vec![10],
            holdout_samples: Vec::new(),
            split_basis: HoldoutBasis::SampleOrder,
            validation_basis: FramingValidationBasis::DiscoveryOnly,
            omitted_candidates: 0,
            omitted_hypothesis_details: 0,
            omitted_candidate_details: 0,
            omitted_alias_candidates: 0,
            prefix_offset_limit: 8,
            search_exhaustive_within_plan: true,
            report_details_complete: true,
            limitations: vec!["bootstrap-lim"],
        };
        let limits = ProtocolLimits::default();
        let dom = build_framing_report(&context, &runs, 1024, limits, Some(&bootstrap));
        let (full, full_truncated) = bounded_report_bytes(&dom, Some(&bootstrap), 1024 * 1024)?;
        assert!(!full_truncated);
        let (compact, compact_truncated) =
            bounded_report_bytes(&dom, Some(&bootstrap), full.len() - 1)?;
        assert!(compact_truncated);
        for maximum in [1024 * 1024, full.len(), full.len() - 1, compact.len(), compact.len() - 1] {
            let expected = bounded_report_bytes(&dom, Some(&bootstrap), maximum)?;
            let actual = build_bounded_framing_report(
                &context,
                &runs,
                1024,
                limits,
                Some(&bootstrap),
                maximum,
            )?;
            assert_eq!(actual, expected, "mismatch for maximum={maximum}");
        }
        Ok(())
    }
}
