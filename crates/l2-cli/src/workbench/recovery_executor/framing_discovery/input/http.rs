use super::collect::{framing_op, graph_work_overflow};
use super::plan::{FramingDiscoveryPlan, HttpChunkLimit, NativeHttpCoverage};
use crate::workbench::recovery_executor::{RecoveryExecutionError, case_input::json_usize};
use l2_workbench::{
    application::http::MAX_HTTP_CHUNKS,
    evidence::{Blob, Node},
    protocol::ByteRange as StreamRange,
    recovery::RecoveryError,
};
use serde_json::Value;
use std::collections::HashMap;

#[derive(Default)]
pub(super) struct NativeHttpEvidenceIndex {
    pub(super) application_checks_by_run: HashMap<u64, Vec<u64>>,
    pub(super) message_candidates_by_run: HashMap<u64, Vec<u64>>,
}

pub(super) fn index_native_http_message_ranges(
    blobs: &HashMap<&str, &Blob>,
    evidence: &NativeHttpEvidenceIndex,
    nodes: &HashMap<u64, &Node>,
    plan: &mut FramingDiscoveryPlan,
) -> Result<(), RecoveryExecutionError> {
    let run_count = plan.cohorts.values().try_fold(0_usize, |count, inputs| {
        count
            .checked_add(inputs.len())
            .ok_or_else(graph_work_overflow)
    })?;
    plan.native_http_coverage_by_run
        .try_reserve(run_count)
        .map_err(framing_op)?;
    for input in plan.cohorts.values().flatten() {
        let blob = blobs
            .get(input.blob_id.as_str())
            .ok_or(RecoveryError::InvariantFailure)?;
        if let Some(coverage) = native_http_coverage_for_run(
            input.node_id,
            input.byte_length,
            input.start_known,
            blob.bytes.len(),
            evidence,
            nodes,
        ) {
            plan.native_http_coverage_by_run
                .insert(input.node_id, coverage);
        } else if input.start_known
            && input.byte_length == blob.bytes.len()
            && blob.bytes.starts_with(b"HTTP/1.")
            && let Some(limit) = chunk_limit(input.node_id, input.byte_length, evidence, nodes)
        {
            plan.http_chunk_limits.try_reserve(1).map_err(framing_op)?;
            plan.http_chunk_limits.insert(input.node_id, limit);
        }
    }
    Ok(())
}

// Only the native parser can establish that a chunked response reached
// the data range ceiling. A header match or another parser limit is insufficient
fn chunk_limit(
    run: u64,
    length: usize,
    evidence: &NativeHttpEvidenceIndex,
    nodes: &HashMap<u64, &Node>,
) -> Option<HttpChunkLimit> {
    let [checks] = evidence.application_checks_by_run.get(&run)?.as_slice() else {
        return None;
    };
    let [candidate] = evidence.message_candidates_by_run.get(&run)?.as_slice() else {
        return None;
    };
    let checks_node = nodes.get(checks)?;
    let http = checks_node.details.get("http")?;
    let [omission] = http.get("budget_omissions")?.as_array()?.as_slice() else {
        return None;
    };
    let [unparsed] = http.get("unparsed")?.as_array()?.as_slice() else {
        return None;
    };
    if !checks_node.details.get("start_known")?.as_bool()?
        || http.get("messages")?.as_u64()? != 1
        || http.get("status")?.as_str()? != "unsupported"
        || omission.get("budget")?.as_str()? != "http_chunks"
        || omission.get("range")? != unparsed
    {
        return None;
    }
    let suffix = parse_application_range(unparsed, length)?;
    let message = &nodes.get(candidate)?.details;
    // A nonempty chunk occupies at least six bytes including both CRLFs
    if suffix.end != length
        || suffix.start < MAX_HTTP_CHUNKS * 6
        || message.get("status")?.as_str()? != "unsupported"
        || message.pointer("/start/kind")?.as_str()? != "response"
        || message.pointer("/framing/kind")?.as_str()? != "chunked"
        || json_usize(message, "chunk_count")? != MAX_HTTP_CHUNKS
        || parse_application_range(message.get("range")?, length)?
            != (StreamRange {
                start: 0,
                end: length,
            })
    {
        return None;
    }
    Some(HttpChunkLimit {
        application_checks_node_id: *checks,
        message_candidate_node_id: *candidate,
        chunk_count: MAX_HTTP_CHUNKS,
        unparsed_offset: suffix.start,
        unparsed_length: suffix.end - suffix.start,
    })
}

fn native_http_coverage_for_run(
    run_node_id: u64,
    expected_length: usize,
    start_known: bool,
    actual_length: usize,
    evidence: &NativeHttpEvidenceIndex,
    nodes: &HashMap<u64, &Node>,
) -> Option<NativeHttpCoverage> {
    if !start_known || expected_length == 0 || expected_length != actual_length {
        return None;
    }
    let [application_checks_node_id] = evidence
        .application_checks_by_run
        .get(&run_node_id)?
        .as_slice()
    else {
        return None;
    };
    let check_node = nodes.get(application_checks_node_id)?;
    if check_node.kind != "application_checks"
        || check_node.details.get("start_known") != Some(&Value::Bool(true))
    {
        return None;
    }
    let http = check_node.details.get("http")?.as_object()?;
    let expected_messages = http.get("messages")?.as_u64()?;
    let candidate_ids = evidence
        .message_candidates_by_run
        .get(&run_node_id)
        .map_or(&[][..], Vec::as_slice);
    if expected_messages != u64::try_from(candidate_ids.len()).ok()? {
        return None;
    }
    let unparsed_ranges = parse_application_ranges(http.get("unparsed")?, actual_length)?;
    let budget_omission_ranges =
        parse_budget_omission_ranges(http.get("budget_omissions")?, actual_length)?;
    let mut complete_messages = Vec::new();
    for candidate_id in candidate_ids {
        let candidate = nodes.get(candidate_id)?;
        if candidate.kind != "http_message_candidate"
            || candidate.details.get("status").and_then(Value::as_str) != Some("complete")
        {
            continue;
        }
        let framing_kind = candidate.details.get("framing")?.get("kind")?.as_str()?;
        if !matches!(
            framing_kind,
            "no_body" | "content_length" | "chunked" | "close_delimited"
        ) {
            return None;
        }
        let range = parse_application_range(candidate.details.get("range")?, actual_length)?;
        if overlaps_any(range, &unparsed_ranges) || overlaps_any(range, &budget_omission_ranges) {
            continue;
        }
        complete_messages.push((range, *candidate_id));
    }
    complete_messages.sort_unstable_by_key(|(range, _)| *range);
    if complete_messages
        .iter()
        .zip(complete_messages.iter().skip(1))
        .any(|((left, _), (right, _))| left.end > right.start)
    {
        return None;
    }
    if complete_messages.is_empty() {
        return None;
    }
    let (message_ranges, message_candidate_node_ids): (Vec<_>, Vec<_>) =
        complete_messages.into_iter().unzip();
    Some(NativeHttpCoverage {
        application_checks_node_id: *application_checks_node_id,
        message_candidate_node_ids,
        message_ranges,
    })
}

fn parse_application_ranges(value: &Value, input_length: usize) -> Option<Vec<StreamRange>> {
    value
        .as_array()?
        .iter()
        .map(|value| parse_application_range(value, input_length))
        .collect()
}

fn parse_budget_omission_ranges(value: &Value, input_length: usize) -> Option<Vec<StreamRange>> {
    value
        .as_array()?
        .iter()
        .map(|value| parse_application_range(value.get("range")?, input_length))
        .collect()
}

fn parse_application_range(value: &Value, input_length: usize) -> Option<StreamRange> {
    let start = json_usize(value, "offset")?;
    let length = json_usize(value, "length")?;
    let end = start.checked_add(length)?;
    (length > 0 && end <= input_length).then_some(StreamRange { start, end })
}

fn overlaps_any(range: StreamRange, others: &[StreamRange]) -> bool {
    others
        .iter()
        .any(|other| range.start < other.end && other.start < range.end)
}

pub(in crate::workbench::recovery_executor) fn range_covered_by_native_messages(
    range: StreamRange,
    message_ranges: &[StreamRange],
) -> bool {
    if range.start >= range.end {
        return false;
    }
    let mut covered_until = range.start;
    for message in message_ranges {
        if message.end <= covered_until {
            continue;
        }
        if message.start > covered_until {
            return false;
        }
        covered_until = message.end;
        if covered_until >= range.end {
            return true;
        }
    }
    false
}
