use crate::workbench::{
    framing_materialize::FramingSelectionBasis,
    recovery_executor::{
        RecoveryExecutionError, RecoveryStage, case_input, tcp_ancestry::TcpAncestryIndex,
    },
};
use l2_workbench::{
    evidence::EvidenceStatus,
    protocol::{ByteRange, Direction, FramingKind},
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};

pub(super) const MAX_OMISSION_EXAMPLES: usize = 32;

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor::record_discovery) struct RecordDiscoveryInputOmissions {
    pub(in crate::workbench::recovery_executor::record_discovery) total: usize,
    pub(in crate::workbench::recovery_executor::record_discovery) reason_counts:
        BTreeMap<std::borrow::Cow<'static, str>, usize>,
    pub(in crate::workbench::recovery_executor::record_discovery) examples: Vec<Value>,
}

impl RecordDiscoveryInputOmissions {
    pub(in crate::workbench::recovery_executor::record_discovery) fn eligibility_only(
        &self,
    ) -> Self {
        self.select(false)
    }

    pub(in crate::workbench::recovery_executor::record_discovery) fn learning_only(&self) -> Self {
        self.select(true)
    }

    fn select(&self, learning: bool) -> Self {
        // Sampling does not change whether a frame has valid source evidence
        let reason_counts = self
            .reason_counts
            .iter()
            .filter(|(reason, _)| is_learning_omission(reason) == learning)
            .map(|(reason, count)| (reason.clone(), *count))
            .collect::<BTreeMap<_, _>>();
        let total = reason_counts.values().sum();
        let examples = self
            .examples
            .iter()
            .filter(|example| {
                example
                    .get("reason")
                    .and_then(Value::as_str)
                    .is_some_and(|reason| is_learning_omission(reason) == learning)
            })
            .cloned()
            .collect();
        Self {
            total,
            reason_counts,
            examples,
        }
    }

    fn record(
        &mut self,
        node_id: u64,
        reason: &'static str,
        source_id: Option<&str>,
    ) -> Result<(), RecoveryExecutionError> {
        self.record_many(reason, 1, source_id, &[node_id])
    }

    pub(super) fn record_many(
        &mut self,
        reason: &'static str,
        count: usize,
        source_id: Option<&str>,
        example_node_ids: &[u64],
    ) -> Result<(), RecoveryExecutionError> {
        self.total = self
            .total
            .checked_add(count)
            .ok_or_else(|| invalid_work("record discovery omission count overflowed"))?;
        let reason_count = self.reason_counts.entry(reason.into()).or_default();
        *reason_count = reason_count
            .checked_add(count)
            .ok_or_else(|| invalid_work("record discovery omission reason count overflowed"))?;
        let remaining = MAX_OMISSION_EXAMPLES.saturating_sub(self.examples.len());
        let examples_to_add = example_node_ids.len().min(remaining);
        self.examples
            .try_reserve(examples_to_add)
            .map_err(|error| operational("record discovery omission allocation failed", error))?;
        for node_id in example_node_ids.iter().take(examples_to_add) {
            self.examples.push(json!({
                "frame_node_id": node_id,
                "reason": reason,
                "source_id": source_id,
            }));
        }
        Ok(())
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor) struct RecordFrameInput {
    pub(in crate::workbench::recovery_executor) node_id: u64,
    pub(in crate::workbench::recovery_executor) blob_id: String,
    pub(in crate::workbench::recovery_executor) receipt_node_id: u64,
    pub(in crate::workbench::recovery_executor) session_node_id: u64,
    pub(in crate::workbench::recovery_executor) direction_node_id: u64,
    pub(in crate::workbench::recovery_executor) episode_node_id: u64,
    pub(in crate::workbench::recovery_executor) session_id: u64,
    pub(in crate::workbench::recovery_executor) frame_index: usize,
    pub(in crate::workbench::recovery_executor) stream_range: ByteRange,
    pub(in crate::workbench::recovery_executor) stream_offset: usize,
    pub(in crate::workbench::recovery_executor) byte_length: usize,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor) enum RecordCohortOrigin {
    TcpMaterialized,
    Relational {
        report_node: u64,
        candidate_index: usize,
    },
    Transformed {
        ancestry_id: String,
    },
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor) struct RecordCohortKey {
    pub(in crate::workbench::recovery_executor) source_id: String,
    pub(in crate::workbench::recovery_executor) scope_json: String,
    pub(in crate::workbench::recovery_executor) endpoints_json: String,
    pub(in crate::workbench::recovery_executor) direction: Direction,
    pub(in crate::workbench::recovery_executor) origin: RecordCohortOrigin,
    pub(in crate::workbench::recovery_executor) framing_rule_json: String,
}

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor) struct RecordDiscoveryPlan {
    /// Full validated frame cohorts used to apply learned schemas after bounded learning
    #[serde(with = "crate::workbench::recovery_executor::checkpoint::collections::btree_map")]
    pub(in crate::workbench::recovery_executor::record_discovery) application_cohorts:
        BTreeMap<RecordCohortKey, Vec<RecordFrameInput>>,
    #[serde(with = "crate::workbench::recovery_executor::checkpoint::collections::btree_map")]
    pub(in crate::workbench::recovery_executor::record_discovery) cohorts:
        BTreeMap<RecordCohortKey, Vec<RecordFrameInput>>,
    #[serde(with = "crate::workbench::recovery_executor::checkpoint::collections::btree_map")]
    pub(in crate::workbench::recovery_executor::record_discovery) cohort_omitted_frames:
        BTreeMap<RecordCohortKey, usize>,
    #[serde(with = "crate::workbench::recovery_executor::checkpoint::collections::btree_map")]
    pub(in crate::workbench::recovery_executor::record_discovery) omissions:
        BTreeMap<Option<String>, RecordDiscoveryInputOmissions>,
    pub(in crate::workbench::recovery_executor::record_discovery) graph_work: usize,
}

impl RecordDiscoveryPlan {
    pub(super) fn record_omission(
        &mut self,
        source_id: Option<&str>,
        node_id: u64,
        reason: &'static str,
    ) -> Result<(), RecoveryExecutionError> {
        self.omissions
            .entry(source_id.map(str::to_owned))
            .or_default()
            .record(node_id, reason, source_id)
    }

    pub(super) fn record_omissions(
        &mut self,
        source_id: &str,
        reason: &'static str,
        count: usize,
        example_node_ids: &[u64],
    ) -> Result<(), RecoveryExecutionError> {
        self.omissions
            .entry(Some(source_id.to_owned()))
            .or_default()
            .record_many(reason, count, Some(source_id), example_node_ids)
    }
}

fn is_learning_omission(reason: &str) -> bool {
    matches!(
        reason,
        "learning_prefix_message_count_limit"
            | "learning_prefix_aggregate_byte_limit"
            | "learning_prefix_message_and_byte_limits"
    )
}

pub(super) type Omission = (Option<String>, &'static str);

pub(super) struct ResolvedFrame {
    pub(super) key: RecordCohortKey,
    pub(super) input: RecordFrameInput,
}

pub(super) struct FrameDescriptor<'a> {
    pub(super) source_id: String,
    pub(super) logical_source_id: String,
    pub(super) blob_id: &'a str,
    pub(super) bytes: &'a [u8],
    pub(super) input_node_id: u64,
    pub(super) frame_index: usize,
    pub(super) stream_range: ByteRange,
    pub(super) schema_version: u32,
    pub(super) framing_rule: FramingKind,
    pub(super) normalized_rule: String,
    pub(super) selection_basis: FramingSelectionBasis,
}

pub(super) struct MaterializationEvidence {
    pub(super) receipt_node_id: u64,
    pub(super) stream_offset: usize,
}

pub(super) struct ResolvedConversation {
    pub(super) session_node_id: u64,
    pub(super) direction_node_id: u64,
    pub(super) episode_node_id: u64,
    pub(super) session_id: u64,
    pub(super) scope: Value,
    pub(super) endpoints: Value,
    pub(super) direction: Direction,
}

#[derive(Default)]
pub(super) struct EdgeIndex {
    pub(super) tcp_ancestry: TcpAncestryIndex,
    pub(super) receipt_parents_by_frame: HashMap<u64, Vec<(u64, EvidenceStatus)>>,
    pub(super) selection_report_parents_by_receipt: HashMap<u64, Vec<(u64, EvidenceStatus)>>,
    pub(super) framing_input_link_counts: HashMap<(u64, u64), usize>,
}

pub(super) fn operational(
    message: &'static str,
    source: impl std::error::Error + 'static,
) -> RecoveryExecutionError {
    case_input::operational(RecoveryStage::RecordDiscovery, message, source)
}

pub(super) fn invalid_work(message: &'static str) -> RecoveryExecutionError {
    case_input::invalid_policy(message)
}
