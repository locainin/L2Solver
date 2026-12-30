use super::collect::{framing_op, graph_work_overflow};
use crate::workbench::recovery_executor::{RecoveryError, RecoveryExecutionError};
use l2_workbench::{
    evidence::{Case, CaseIdentity, EvidenceStatus, RetainedEdge},
    protocol::{ByteRange as StreamRange, Direction, MessageContext},
};
use std::collections::{BTreeMap, HashMap};

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor::framing_discovery) struct FramingInputOmissions {
    pub(in crate::workbench::recovery_executor::framing_discovery) counts:
        BTreeMap<std::borrow::Cow<'static, str>, usize>,
    pub(in crate::workbench::recovery_executor::framing_discovery) total: usize,
    pub(in crate::workbench::recovery_executor::framing_discovery) example:
        Option<(u64, std::borrow::Cow<'static, str>)>,
}

impl FramingInputOmissions {
    pub(super) fn record(
        &mut self,
        reason: &'static str,
        node_id: u64,
    ) -> Result<(), RecoveryExecutionError> {
        if self.example.is_none() {
            self.example = Some((node_id, reason.into()));
        }
        let count = self.counts.entry(reason.into()).or_default();
        *count = count.checked_add(1).ok_or_else(graph_work_overflow)?;
        self.total = self.total.checked_add(1).ok_or_else(graph_work_overflow)?;
        Ok(())
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor) struct FramingInput {
    pub(in crate::workbench::recovery_executor) node_id: u64,
    pub(in crate::workbench::recovery_executor) blob_id: String,
    pub(in crate::workbench::recovery_executor) source_id: String,
    pub(in crate::workbench::recovery_executor) context: MessageContext,
    pub(in crate::workbench::recovery_executor) direction_node_id: u64,
    pub(in crate::workbench::recovery_executor) direction_contains_status: EvidenceStatus,
    pub(in crate::workbench::recovery_executor) episode_node_id: u64,
    pub(in crate::workbench::recovery_executor) episode_contains_status: EvidenceStatus,
    // Episode identity prevents unrelated conversations from sharing evidence
    // First-packet order keeps discovery partitions stable across insertion order
    pub(in crate::workbench::recovery_executor) session_order: u64,
    pub(in crate::workbench::recovery_executor) stream_offset: usize,
    pub(in crate::workbench::recovery_executor) byte_length: usize,
    pub(in crate::workbench::recovery_executor) start_known: bool,
    pub(in crate::workbench::recovery_executor) end_observed: bool,
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor) struct FramingDiscoveryPlan {
    #[serde(with = "crate::workbench::recovery_executor::checkpoint::collections::btree_map")]
    pub(in crate::workbench::recovery_executor::framing_discovery) cohorts:
        BTreeMap<FramingCohortKey, Vec<FramingInput>>,
    #[serde(with = "crate::workbench::recovery_executor::checkpoint::collections::btree_map")]
    pub(in crate::workbench::recovery_executor::framing_discovery) omissions:
        BTreeMap<Option<String>, FramingInputOmissions>,
    pub(in crate::workbench::recovery_executor::framing_discovery) graph_work: usize,
    #[serde(with = "crate::workbench::recovery_executor::checkpoint::collections::hash_map")]
    pub(super) native_http_coverage_by_run: HashMap<u64, NativeHttpCoverage>,
    // Budget-limited messages never enter the complete native coverage index
    #[serde(
        default,
        skip_serializing_if = "HashMap::is_empty",
        with = "crate::workbench::recovery_executor::checkpoint::collections::hash_map"
    )]
    pub(in crate::workbench::recovery_executor::framing_discovery) http_chunk_limits:
        HashMap<u64, HttpChunkLimit>,
    #[serde(skip)]
    pub(super) case_identity: Option<CaseIdentity>,
    pub(super) node_high_water_mark: usize,
    pub(super) edge_high_water_mark: usize,
    pub(super) blob_high_water_mark: usize,
}

impl FramingDiscoveryPlan {
    pub(in crate::workbench::recovery_executor) fn bind_restored_case(
        &mut self,
        case: &Case,
    ) -> Result<(), RecoveryExecutionError> {
        if self.node_high_water_mark > case.nodes().len()
            || self.edge_high_water_mark > case.edge_count()
            || self.blob_high_water_mark > case.blobs().len()
        {
            return Err(RecoveryError::InvalidCheckpoint.into());
        }
        self.case_identity = Some(case.identity());
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn cohort_inputs(
        &self,
    ) -> impl Iterator<Item = (&FramingCohortKey, &FramingInput)> {
        self.cohorts
            .iter()
            .flat_map(|(key, inputs)| inputs.iter().map(move |input| (key, input)))
    }

    pub(in crate::workbench::recovery_executor::framing_discovery) fn matches_case(
        &self,
        case: &Case,
    ) -> Result<bool, RecoveryExecutionError> {
        let has_same_case_identity = self
            .case_identity
            .as_ref()
            .is_some_and(|identity| identity.identifies(case));
        if !has_same_case_identity || case.blobs().len() < self.blob_high_water_mark {
            return Ok(false);
        }

        let Some(appended_nodes) = case.nodes().get(self.node_high_water_mark..) else {
            return Ok(false);
        };
        if appended_nodes
            .iter()
            .any(|node| node.kind == "tcp_byte_run")
        {
            return Ok(false);
        }

        if self.edge_high_water_mark > case.edge_count() {
            return Ok(false);
        }
        for page in case.edge_pages(self.edge_high_water_mark, None) {
            if page.map_err(framing_op)?.iter().any(|edge| {
                appended_edge_changes_framing_inputs(case, edge, self.node_high_water_mark)
            }) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(in crate::workbench::recovery_executor) fn native_http_message_ranges(
        &self,
        run_node_id: u64,
    ) -> Option<&[StreamRange]> {
        self.native_http_coverage_by_run
            .get(&run_node_id)
            .map(|coverage| coverage.message_ranges.as_slice())
    }

    pub(in crate::workbench::recovery_executor) const fn native_http_coverage_by_run(
        &self,
    ) -> &HashMap<u64, NativeHttpCoverage> {
        &self.native_http_coverage_by_run
    }

    pub(in crate::workbench::recovery_executor) fn source_eligibility_omissions(
        &self,
        source_id: &str,
    ) -> usize {
        self.omissions
            .iter()
            .find_map(|(source, omission)| {
                (source.as_deref() == Some(source_id)).then_some(omission.total)
            })
            .unwrap_or(0)
    }

    pub(super) fn record_omission(
        &mut self,
        source_id: Option<&str>,
        reason: &'static str,
        node_id: u64,
    ) -> Result<(), RecoveryExecutionError> {
        self.omissions
            .entry(source_id.map(str::to_owned))
            .or_default()
            .record(reason, node_id)
    }
}

#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor::framing_discovery) struct HttpChunkLimit {
    pub(super) application_checks_node_id: u64,
    pub(super) message_candidate_node_id: u64,
    pub(super) chunk_count: usize,
    pub(super) unparsed_offset: usize,
    pub(super) unparsed_length: usize,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor) struct NativeHttpCoverage {
    pub(in crate::workbench::recovery_executor) application_checks_node_id: u64,
    pub(in crate::workbench::recovery_executor) message_candidate_node_ids: Vec<u64>,
    pub(in crate::workbench::recovery_executor) message_ranges: Vec<StreamRange>,
}

fn appended_edge_changes_framing_inputs(
    case: &Case,
    edge: &RetainedEdge,
    node_high_water_mark: usize,
) -> bool {
    let parent = case.node(edge.from);
    let nodes = case.nodes();
    let child = nodes
        .binary_search_by_key(&edge.to, |node| node.id)
        .ok()
        .and_then(|index| nodes.get(index).map(|node| (index, node)));
    let (Some(parent), Some((child_index, child))) = (parent, child) else {
        return false;
    };
    if matches!(
        (
            edge.relation.as_str(),
            parent.kind.as_str(),
            child.kind.as_str()
        ),
        ("tested_by", "tcp_byte_run", "application_checks")
            | ("parsed_as", "tcp_byte_run", "http_message_candidate")
    ) {
        return true;
    }
    if edge.relation != "contains" {
        return false;
    }
    if child_index >= node_high_water_mark {
        return false;
    }

    matches!(
        (parent.kind.as_str(), child.kind.as_str()),
        ("tcp_direction", "tcp_byte_run") | ("tcp_episode", "tcp_direction")
    )
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor) struct FramingCohortKey {
    pub(in crate::workbench::recovery_executor) source_id: String,
    pub(in crate::workbench::recovery_executor) scope: String,
    pub(in crate::workbench::recovery_executor) endpoint_pair: String,
    pub(in crate::workbench::recovery_executor) direction: Direction,
}
