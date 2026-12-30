//! Consecutive observations registered under one receipt share an origin

use super::drain::{operational, record_frame_input};
use super::state::DerivedDiscovery;
use crate::workbench::recovery_executor::{
    RecoveryCandidateId, RecoveryExecutionError, record_discovery::RecordFrameInput,
};
use l2_workbench::{evidence::Case, recovery::RecoveryError};

type Result<T> = std::result::Result<T, RecoveryExecutionError>;

// Older checkpoints carry a complete RecordFrameInput in the second position.
// Its node and receipt still identify the same immutable observation. Treat
// such rows as singleton spans and reread the checked Case rather than copies
#[derive(serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor) struct RecordSpan {
    node_id: u64,
    receipt_node_id: u64,
    #[serde(default)]
    following: u64,
}

pub(in crate::workbench::recovery_executor) type RecordSpans =
    Vec<(RecoveryCandidateId, RecordSpan)>;

impl RecordSpan {
    pub(super) fn register(
        spans: &mut RecordSpans,
        parent: RecoveryCandidateId,
        receipt: u64,
        node: u64,
    ) -> Result<()> {
        Self {
            node_id: node,
            receipt_node_id: receipt,
            following: 0,
        }
        .append(spans, parent)
    }

    pub(super) fn append(self, spans: &mut RecordSpans, parent: RecoveryCandidateId) -> Result<()> {
        if let Some((owner, span)) = spans.last_mut()
            && parent == *owner
            && self.receipt_node_id == span.receipt_node_id
            && span.last()?.checked_add(1) == Some(self.node_id)
        {
            span.following = self.last()? - span.node_id;
            return Ok(());
        }
        spans
            .try_reserve(1)
            .map_err(|source| operational("pending record span allocation failed", source))?;
        spans.push((parent, self));
        Ok(())
    }

    fn last(&self) -> Result<u64> {
        self.node_id
            .checked_add(self.following)
            .ok_or_else(|| RecoveryError::InvalidCheckpoint.into())
    }

    pub(in crate::workbench::recovery_executor) const fn first(&self) -> u64 {
        self.node_id
    }

    pub(in crate::workbench::recovery_executor) fn parent(
        spans: &[(RecoveryCandidateId, Self)],
        node: u64,
    ) -> Result<RecoveryCandidateId> {
        let index = spans.partition_point(|(_, span)| span.node_id <= node);
        let (owner, span) = index
            .checked_sub(1)
            .and_then(|n| spans.get(n))
            .ok_or(RecoveryError::InvariantFailure)?;
        if node > span.last()? {
            return Err(RecoveryError::InvariantFailure.into());
        }
        Ok(*owner)
    }
}

impl DerivedDiscovery {
    // Every span belongs to one retained framing receipt. Verify boundaries
    // before reserving anything proportional to a restored occurrence count
    pub(in crate::workbench::recovery_executor) fn record_inputs(
        &self,
        case: &Case,
        spans: &[(RecoveryCandidateId, RecordSpan)],
    ) -> Result<Vec<RecordFrameInput>> {
        let mut total = 0usize;
        let mut previous = None;
        for (_, span) in spans {
            let last = span.last()?;
            if previous.is_some_and(|id| id >= span.node_id) || case.node(last).is_none() {
                return Err(RecoveryError::InvalidCheckpoint.into());
            }
            previous = Some(last);
            total = usize::try_from(span.following)
                .ok()
                .and_then(|count| count.checked_add(1))
                .and_then(|count| total.checked_add(count))
                .filter(|count| *count <= case.nodes().len())
                .ok_or(RecoveryError::InvalidCheckpoint)?;
        }
        let mut inputs = Vec::new();
        inputs
            .try_reserve_exact(total)
            .map_err(|source| operational("derived record input allocation failed", source))?;
        for (_, span) in spans {
            let source = case
                .node(span.receipt_node_id)
                .filter(|receipt| {
                    matches!(
                        receipt.kind.as_str(),
                        "custom_protocol_framing_receipt" | "paged_framing_receipt"
                    )
                })
                .and_then(|receipt| receipt.details.get("input_node")?.as_u64())
                .ok_or(RecoveryError::InvalidCheckpoint)?;
            let parent = self
                .contexts_by_node
                .get(&source)
                .ok_or(RecoveryError::InvalidCheckpoint)?;
            for id in span.node_id..=span.last()? {
                let frame = case
                    .node(id)
                    .filter(|frame| {
                        frame.kind == "custom_protocol_frame"
                            && frame
                                .details
                                .get("input_node")
                                .and_then(serde_json::Value::as_u64)
                                == Some(source)
                    })
                    .ok_or(RecoveryError::InvalidCheckpoint)?;
                inputs.push(record_frame_input(
                    frame,
                    span.receipt_node_id,
                    &parent.input,
                )?);
            }
        }
        Ok(inputs)
    }
}
