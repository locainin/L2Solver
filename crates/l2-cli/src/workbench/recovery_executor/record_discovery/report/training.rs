//! Supplement a lone decoded seed with the next complete indexed observation

use super::super::input::RecordCohortOrigin;
use super::{RecordDiscoveryContext, indexed::IndexedRun};
use crate::workbench::records::service::RecordRun;
use crate::workbench::recovery_executor::{
    Executor, RecoveryExecutionError, evidence::add_transaction_links,
};
use l2_workbench::{
    evidence::{Case, EvidenceStatus},
    protocol::ByteRange,
    recovery::RecoveryError,
};
use serde::Serialize;

#[derive(Clone, Serialize)]
pub(super) struct PagedTraining {
    input_node: u64,
    receipt_node: u64,
    frame_index: usize,
    stream_range: ByteRange,
}

impl Executor<'_> {
    // One message cannot exhibit a changing sequence. Borrow only its immediate
    // successor, and only if the policy would admit both as ordinary inputs
    pub(super) fn page_training(&self, context: &RecordDiscoveryContext) -> Option<PagedTraining> {
        let [seed] = context.inputs.as_slice() else {
            return None;
        };
        if !matches!(context.key.origin, RecordCohortOrigin::Transformed { .. })
            || context.application_inputs.len() != 1
            || context.application_inputs.first()?.node_id != seed.node_id
            || seed.frame_index != 0
            || seed.byte_length < 3
        {
            return None;
        }
        let limits = self.policy.record_schema_proposal_limits.discovery;
        let resources = &self.policy.resources;
        let end = seed.byte_length.checked_mul(2)?;
        if limits.max_messages < 2
            || limits.record_limits.max_records < 2
            || limits.record_limits.max_input_bytes < end
            || resources.max_inputs_per_candidate < 2
            || resources.max_origins_per_candidate < 2
            || resources.max_input_bytes_per_item < seed.byte_length
            || resources.max_total_input_bytes_per_candidate < end
        {
            return None;
        }
        let receipt = self.case.node(seed.receipt_node_id)?;
        let details = &receipt.details;
        let run = IndexedRun::from_members(details, &context.inputs, true)?;
        if receipt.kind != "custom_protocol_framing_receipt"
            || run.first_frame != 1
            || run.end_frame < 2
            || !RecordRun::matches_decoded_source(self.case, run.input_node, details)
        {
            return None;
        }
        // Anchor the physical seed to the same decoded input as the borrowed
        // range. A matching decoder hash alone cannot bind an unrelated frame
        let node = self.case.node(seed.node_id)?;
        let source = self
            .case
            .blob(self.case.node(run.input_node)?.blob.as_deref()?)?;
        if node.kind != "custom_protocol_frame"
            || node.details.get("input_node")?.as_u64()? != run.input_node
            || node.blob.as_deref() != Some(seed.blob_id.as_str())
            || source.bytes.get(..seed.byte_length)? != self.case.blob(&seed.blob_id)?.bytes
        {
            return None;
        }
        Some(PagedTraining {
            input_node: run.input_node,
            receipt_node: run.receipt_node,
            frame_index: 1,
            stream_range: ByteRange {
                start: seed.byte_length,
                end,
            },
        })
    }
}

impl PagedTraining {
    pub(super) const fn width(&self) -> usize {
        self.stream_range.end - self.stream_range.start
    }

    pub(super) fn bytes<'a>(
        &self,
        case: &'a Case,
        seed: u64,
    ) -> Result<&'a [u8], RecoveryExecutionError> {
        // A replay must still have the recorded path from input to receipt to seed
        if !case.has_edge(
            self.input_node,
            self.receipt_node,
            "framing_tested_by",
            EvidenceStatus::Observed,
        )? || !case.has_edge(
            self.receipt_node,
            seed,
            "materialized",
            EvidenceStatus::Observed,
        )? {
            return Err(RecoveryError::InvariantFailure.into());
        }
        case.node(self.input_node)
            .and_then(|node| node.blob.as_deref())
            .and_then(|blob| case.blob(blob))
            .and_then(|blob| {
                blob.bytes
                    .get(self.stream_range.start..self.stream_range.end)
            })
            .ok_or_else(|| RecoveryError::InvariantFailure.into())
    }

    pub(super) fn link(&self, case: &mut Case, report: u64) -> Result<(), RecoveryExecutionError> {
        add_transaction_links(
            case,
            report,
            &[self.input_node, self.receipt_node],
            "record_discovery_paged_input",
            EvidenceStatus::Unresolved,
            "Training borrowed the exact indexed frame identified in the discovery report",
        )
    }
}
