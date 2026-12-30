//! Full-source coverage counters and capture-summary omission aggregation

use super::invalid;
use l2_workbench::{
    evidence::{Case, DiskGraph, GraphRead, Node},
    investigation::BuildResult,
    job::Job,
    reconstruction::RecordRetentionLimit,
    store::{Flow, FlowCohortCoverage, FlowPageCoverage, IngestReceipt},
};
use serde::Serialize;
use std::error::Error;

/// Counters from a successful source read through clean EOF, separate from flow analysis
/// coverage
#[derive(Clone, Debug, Serialize)]
pub struct SourceCoverage {
    pub source_id: String,
    pub bytes: u64,
    pub packet_records: u64,
    pub supported_transport_records: u64,
    /// Includes records without a supported tuple, such as non-transport frames
    pub packets_without_supported_transport: u64,
    #[serde(serialize_with = "l2_workbench::capture_collection::serialize")]
    pub collection_summary: l2_pcap::CollectionSummary,
}

/// Aggregate selected, retained, and omitted records across each indexed flow
///
/// Incomplete flows include reconstruction and downstream evidence or parser omissions
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct FlowAnalysisCoverage {
    pub flows: u64,
    pub complete_flows: u64,
    pub incomplete_flows: u64,
    /// Flows whose selected records were truncated at a retention ceiling
    pub selection_truncated_flows: u64,
    /// Flows whose first omitted record reached the frame ceiling
    pub frame_limited_flows: u64,
    /// Flows whose first omitted record exceeded remaining byte capacity
    pub byte_limited_flows: u64,
    /// Flows whose first omitted record reached the retained unit ceiling
    pub unit_limited_flows: u64,
    /// Flows with one or more reconstruction range omissions
    pub range_omission_flows: u64,
    /// Flows with any reconstruction omission from the capture summary
    pub reconstruction_omission_flows: u64,
    pub omitted_tcp_records: u64,
    pub omitted_fragments: u64,
    /// TCP and fragment range omissions reported by the capture summary
    pub omitted_sequence_ranges: u64,
    /// Byte positions affected by omitted observations or rejected range reservations
    pub omitted_tcp_bytes: u64,
    pub omitted_tcp_observations: u64,
    /// Byte positions affected by omitted observations or rejected range reservations
    pub omitted_fragment_bytes: u64,
    pub omitted_fragment_observations: u64,
    /// Ranges rejected before observation coverage could be built
    pub unmeasured_omitted_ranges: u64,
    pub omitted_state_observations: u64,
    pub selected_flow_records: u64,
    pub retained_flow_records: u64,
    pub omitted_flow_records: u64,
    /// Independent later-page analyses, with non-overlapping selected packet records
    pub supplementary_pages: SupplementaryPageCoverage,
}

/// Coverage for independent Cases built after each flow's retained prefix
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct SupplementaryPageCoverage {
    pub flows: u64,
    pub pages: u64,
    pub selected_records: u64,
    pub retained_records: u64,
    pub omitted_records: u64,
    /// Capture-summary reconstruction omissions from independent page Cases
    pub reconstruction_omissions: ReconstructionOmissionCoverage,
}

/// Full-source acquisition counters and downstream flow-analysis coverage
#[derive(Clone, Debug, Serialize)]
pub struct FullSourceCoverage {
    pub source: SourceCoverage,
    pub analysis: FlowAnalysisCoverage,
    /// Exact reconstruction omissions from cohort capture summaries
    pub cohort_reconstruction: ReconstructionOmissionCoverage,
    /// `None` means the caller deliberately did not request cross-flow analysis
    pub cohort_analysis: Option<FlowCohortCoverage>,
}

/// Capture-summary omission totals for one set of analyzed Cases
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct ReconstructionOmissionCoverage {
    pub cases: u64,
    pub cases_with_omissions: u64,
    pub omitted_tcp_records: u64,
    pub omitted_fragments: u64,
    pub omitted_sequence_ranges: u64,
    /// Byte positions affected by omitted observations or rejected range reservations
    pub omitted_tcp_bytes: u64,
    pub omitted_tcp_observations: u64,
    /// Byte positions affected by omitted observations or rejected range reservations
    pub omitted_fragment_bytes: u64,
    pub omitted_fragment_observations: u64,
    /// Ranges rejected before observation coverage could be built
    pub unmeasured_omitted_ranges: u64,
    pub omitted_state_observations: u64,
}

impl ReconstructionOmissionCoverage {
    pub(super) fn record(
        &mut self,
        next: ReconstructionCaseOmissions,
    ) -> Result<(), Box<dyn Error>> {
        self.cases = add_counter(self.cases, 1)?;
        if next.has_omissions() {
            self.cases_with_omissions = add_counter(self.cases_with_omissions, 1)?;
        }
        self.omitted_tcp_records = add_counter(self.omitted_tcp_records, next.omitted_tcp_records)?;
        self.omitted_fragments = add_counter(self.omitted_fragments, next.omitted_fragments)?;
        self.omitted_sequence_ranges =
            add_counter(self.omitted_sequence_ranges, next.omitted_sequence_ranges)?;
        self.omitted_tcp_bytes = add_counter(self.omitted_tcp_bytes, next.omitted_tcp_bytes)?;
        self.omitted_tcp_observations =
            add_counter(self.omitted_tcp_observations, next.omitted_tcp_observations)?;
        self.omitted_fragment_bytes =
            add_counter(self.omitted_fragment_bytes, next.omitted_fragment_bytes)?;
        self.omitted_fragment_observations = add_counter(
            self.omitted_fragment_observations,
            next.omitted_fragment_observations,
        )?;
        self.unmeasured_omitted_ranges = add_counter(
            self.unmeasured_omitted_ranges,
            next.unmeasured_omitted_ranges,
        )?;
        self.omitted_state_observations = add_counter(
            self.omitted_state_observations,
            next.omitted_state_observations,
        )?;
        Ok(())
    }
}

/// Reconstruction omissions reported by one capture summary
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReconstructionCaseOmissions {
    pub omitted_tcp_records: u64,
    pub omitted_fragments: u64,
    pub omitted_sequence_ranges: u64,
    pub omitted_tcp_bytes: u64,
    pub omitted_tcp_observations: u64,
    pub omitted_fragment_bytes: u64,
    pub omitted_fragment_observations: u64,
    pub unmeasured_omitted_ranges: u64,
    pub omitted_state_observations: u64,
}

impl ReconstructionCaseOmissions {
    pub const fn has_omissions(self) -> bool {
        self.omitted_tcp_records != 0
            || self.omitted_fragments != 0
            || self.omitted_sequence_ranges != 0
            || self.omitted_tcp_bytes != 0
            || self.omitted_tcp_observations != 0
            || self.omitted_fragment_bytes != 0
            || self.omitted_fragment_observations != 0
            || self.unmeasured_omitted_ranges != 0
            || self.omitted_state_observations != 0
    }
}

/// Per-flow retention and analysis status
pub struct PerFlowCoverage {
    /// Source records indexed for this flow
    pub selected_records: u64,
    /// Source records retained for flow analysis
    pub retained_records: u64,
    /// Selected source records omitted after a retention ceiling was reached
    pub omitted_records: u64,
    /// Retention ceilings reached at the first omitted source record
    pub retention_limits: Vec<RecordRetentionLimit>,
    /// Reconstruction omissions reported by the capture summary
    pub reconstruction_omissions: ReconstructionCaseOmissions,
    /// Completeness of the full retained flow analysis
    pub complete: bool,
}

pub(super) fn source_coverage(receipt: &IngestReceipt) -> SourceCoverage {
    SourceCoverage {
        source_id: receipt.source_id.clone(),
        bytes: receipt.bytes,
        packet_records: receipt.packets,
        supported_transport_records: receipt.transport_packets,
        packets_without_supported_transport: receipt.unsupported_transport_packets,
        collection_summary: receipt.collection_summary,
    }
}

pub(super) fn per_flow_coverage(
    flow: &Flow,
    result: &BuildResult,
) -> Result<PerFlowCoverage, Box<dyn Error>> {
    let capture_summary = capture_summary(&result.case)?;
    let selection = result
        .case
        .nodes()
        .iter()
        .find(|node| node.kind == "index_flow_selection")
        .ok_or_else(|| invalid("flow analysis is missing its selection receipt"))?;
    flow_coverage_from_receipts(flow.packets, result.complete, capture_summary, selection)
}

/// Recompute coverage from the two authoritative native receipts in a sealed graph
pub fn sealed_selection_coverage(
    expected_records: u64,
    graph: &DiskGraph,
    complete: bool,
    job: Option<&Job>,
) -> Result<PerFlowCoverage, Box<dyn Error>> {
    let mut after = 0;
    let mut capture = None;
    let mut selection = None;
    loop {
        if let Some(job) = job {
            job.check_cancelled()?;
        }
        let page = graph.node_page(after, 64)?;
        if page.is_empty() {
            return Err(invalid("sealed flow lacks its native coverage receipts"));
        }
        for node in page {
            after = node.id;
            match node.kind.as_str() {
                "capture_summary" if capture.is_none() => capture = Some(node),
                "index_flow_selection" if selection.is_none() => selection = Some(node),
                _ => continue,
            }
            if let (Some(capture), Some(selection)) = (&capture, &selection) {
                if selection
                    .details
                    .get("selected_records")
                    .and_then(serde_json::Value::as_u64)
                    != Some(expected_records)
                {
                    return Err(invalid(
                        "sealed selection disagrees with the indexed record count",
                    ));
                }
                return flow_coverage_from_receipts(expected_records, complete, capture, selection);
            }
        }
    }
}

fn flow_coverage_from_receipts(
    selected_records: u64,
    complete: bool,
    capture_summary: &Node,
    selection: &Node,
) -> Result<PerFlowCoverage, Box<dyn Error>> {
    let reconstruction_retained_records = capture_summary
        .details
        .get("retained_frames")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| invalid("flow analysis is missing its retained record count"))?;
    let retained_records = selection
        .details
        .get("retained_input_records")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| invalid("flow selection receipt is missing its retained prefix count"))?;
    if retained_records != reconstruction_retained_records {
        return Err(invalid(
            "flow input retention and reconstruction prefix counts disagree",
        ));
    }
    let omitted_records = selected_records
        .checked_sub(retained_records)
        .ok_or_else(|| invalid("flow analysis retained more records than were selected"))?;
    let retention_limits: Vec<RecordRetentionLimit> = serde_json::from_value(
        selection
            .details
            .get("retention_limits")
            .cloned()
            .ok_or_else(|| invalid("flow selection receipt is missing retention limits"))?,
    )?;
    let retention_status = selection
        .details
        .get("retention_status")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| invalid("flow selection receipt is missing its retention status"))?;
    let expected_status = if omitted_records == 0 {
        "complete"
    } else {
        "resource_truncated_prefix"
    };
    if retention_status != expected_status || (omitted_records == 0) != retention_limits.is_empty()
    {
        return Err(invalid("flow selection retention coverage is inconsistent"));
    }
    let reconstruction_omissions = capture_summary_omissions(capture_summary)?;
    Ok(PerFlowCoverage {
        selected_records,
        retained_records,
        omitted_records,
        retention_limits,
        reconstruction_omissions,
        complete,
    })
}

pub(super) fn reconstruction_case_omissions(
    case: &Case,
) -> Result<ReconstructionCaseOmissions, Box<dyn Error>> {
    capture_summary_omissions(capture_summary(case)?)
}

fn capture_summary(case: &Case) -> Result<&Node, Box<dyn Error>> {
    case.nodes()
        .iter()
        .find(|node| node.kind == "capture_summary")
        .ok_or_else(|| invalid("flow analysis is missing its capture summary"))
}

fn capture_summary_omissions(
    summary: &Node,
) -> Result<ReconstructionCaseOmissions, Box<dyn Error>> {
    let read_count = |name, message| {
        summary
            .details
            .get(name)
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| invalid(message))
    };
    Ok(ReconstructionCaseOmissions {
        omitted_tcp_records: read_count(
            "omitted_tcp_records",
            "capture summary is missing its omitted TCP record count",
        )?,
        omitted_fragments: read_count(
            "omitted_fragments",
            "capture summary is missing its omitted fragment count",
        )?,
        omitted_sequence_ranges: read_count(
            "omitted_sequence_ranges",
            "capture summary is missing its omitted sequence range count",
        )?,
        omitted_tcp_bytes: read_count(
            "omitted_tcp_bytes",
            "capture summary is missing its omitted TCP byte count",
        )?,
        omitted_tcp_observations: read_count(
            "omitted_tcp_observations",
            "capture summary is missing its omitted TCP observation count",
        )?,
        omitted_fragment_bytes: read_count(
            "omitted_fragment_bytes",
            "capture summary is missing its omitted fragment byte count",
        )?,
        omitted_fragment_observations: read_count(
            "omitted_fragment_observations",
            "capture summary is missing its omitted fragment observation count",
        )?,
        unmeasured_omitted_ranges: read_count(
            "unmeasured_omitted_ranges",
            "capture summary is missing its unmeasured range count",
        )?,
        omitted_state_observations: read_count(
            "omitted_state_observations",
            "capture summary is missing its omitted state observation count",
        )?,
    })
}

pub(super) fn add_flow_coverage(
    total: &mut FlowAnalysisCoverage,
    next: &PerFlowCoverage,
) -> Result<(), Box<dyn Error>> {
    total.flows = add_counter(total.flows, 1)?;
    if next.complete {
        total.complete_flows = add_counter(total.complete_flows, 1)?;
    } else {
        total.incomplete_flows = add_counter(total.incomplete_flows, 1)?;
    }
    total.selected_flow_records = add_counter(total.selected_flow_records, next.selected_records)?;
    total.retained_flow_records = add_counter(total.retained_flow_records, next.retained_records)?;
    total.omitted_flow_records = add_counter(total.omitted_flow_records, next.omitted_records)?;
    if next.omitted_records != 0 {
        total.selection_truncated_flows = add_counter(total.selection_truncated_flows, 1)?;
    }
    if next.reconstruction_omissions.has_omissions() {
        total.reconstruction_omission_flows = add_counter(total.reconstruction_omission_flows, 1)?;
    }
    total.omitted_tcp_records = add_counter(
        total.omitted_tcp_records,
        next.reconstruction_omissions.omitted_tcp_records,
    )?;
    total.omitted_fragments = add_counter(
        total.omitted_fragments,
        next.reconstruction_omissions.omitted_fragments,
    )?;
    total.omitted_sequence_ranges = add_counter(
        total.omitted_sequence_ranges,
        next.reconstruction_omissions.omitted_sequence_ranges,
    )?;
    total.omitted_tcp_bytes = add_counter(
        total.omitted_tcp_bytes,
        next.reconstruction_omissions.omitted_tcp_bytes,
    )?;
    total.omitted_tcp_observations = add_counter(
        total.omitted_tcp_observations,
        next.reconstruction_omissions.omitted_tcp_observations,
    )?;
    total.omitted_fragment_bytes = add_counter(
        total.omitted_fragment_bytes,
        next.reconstruction_omissions.omitted_fragment_bytes,
    )?;
    total.omitted_fragment_observations = add_counter(
        total.omitted_fragment_observations,
        next.reconstruction_omissions.omitted_fragment_observations,
    )?;
    total.unmeasured_omitted_ranges = add_counter(
        total.unmeasured_omitted_ranges,
        next.reconstruction_omissions.unmeasured_omitted_ranges,
    )?;
    total.omitted_state_observations = add_counter(
        total.omitted_state_observations,
        next.reconstruction_omissions.omitted_state_observations,
    )?;
    for limit in &next.retention_limits {
        let count = match limit {
            RecordRetentionLimit::Frames => &mut total.frame_limited_flows,
            RecordRetentionLimit::Bytes => &mut total.byte_limited_flows,
            RecordRetentionLimit::Units => &mut total.unit_limited_flows,
        };
        *count = add_counter(*count, 1)?;
    }
    if next.reconstruction_omissions.omitted_sequence_ranges != 0 {
        total.range_omission_flows = add_counter(total.range_omission_flows, 1)?;
    }
    Ok(())
}

pub(super) fn add_supplementary_page_coverage(
    total: &mut SupplementaryPageCoverage,
    next: FlowPageCoverage,
) -> Result<(), Box<dyn Error>> {
    let total_pages = add_counter(total.pages, next.pages)?;
    let accounted_records = next
        .retained_records
        .checked_add(next.omitted_records)
        .ok_or("supplementary flow page record total overflow")?;
    if accounted_records != next.selected_records {
        return Err(invalid("supplementary page record counts are inconsistent"));
    }
    if (next.pages == 0) != (next.selected_records == 0) {
        return Err(invalid(
            "supplementary page count disagrees with selected records",
        ));
    }
    if total.reconstruction_omissions.cases != total_pages {
        return Err(invalid(
            "supplementary page reconstruction Case count disagrees with page count",
        ));
    }
    if next.pages != 0 {
        total.flows = add_counter(total.flows, 1)?;
    }
    total.pages = total_pages;
    total.selected_records = add_counter(total.selected_records, next.selected_records)?;
    total.retained_records = add_counter(total.retained_records, next.retained_records)?;
    total.omitted_records = add_counter(total.omitted_records, next.omitted_records)?;
    Ok(())
}

fn add_counter(total: u64, next: u64) -> Result<u64, Box<dyn Error>> {
    total
        .checked_add(next)
        .ok_or_else(|| invalid("full-source coverage count overflow"))
}
