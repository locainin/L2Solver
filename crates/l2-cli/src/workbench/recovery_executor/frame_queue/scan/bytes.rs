//! A complete short-frame pass can share the discovery report and its exact input links

use super::{BudgetCheck, Executor, PAGE_BYTES, Probe, RecoveryError, RecoveryExecutionError};
use crate::{recovery_ledger::ByteNegatives, workbench::framing_materialize::contextual_bytes};
use l2_workbench::recovery::{RecoveryCandidate, RecoveryInput};

impl Executor<'_> {
    pub(in crate::workbench::recovery_executor) fn check_decoded_bytes(
        &mut self,
        candidate: &RecoveryCandidate,
        pairs: bool,
    ) -> Result<Option<ByteNegatives>, RecoveryExecutionError> {
        if !self.plan.recipes.is_empty() || !self.plan.record_schemas.is_empty() {
            return Ok(None);
        }
        let available = self.coordinator.remaining_work_bytes();
        let mut probe = Probe::new(&self.policy, self.plan.discover_transforms, available)?;
        let each = probe
            .scan_cost(1)?
            .checked_add(1)
            .ok_or(RecoveryError::InvariantFailure)?;
        let mut negatives = ByteNegatives::start(pairs);
        let pair_cost = if pairs { probe.scan_cost(2)? } else { 0 };
        let mut checked = [false; 256];
        // Follow the origin order used by case_transaction_and_finish. A single
        // hit or unresolved operation sends the entire rule down the usual path
        let mut complete = true;
        'inputs: for &origin in candidate
            .inputs()
            .iter()
            .flat_map(RecoveryInput::origin_node_ids)
        {
            let node = self
                .case
                .node(origin)
                .ok_or(RecoveryError::InvariantFailure)?;
            if node.kind != "decoding_output" || !self.derived_discovery.has_context(origin) {
                complete = false;
                break;
            }
            // Require the same completed decoder and input links used when
            // materializing a positive frame or a larger partition
            let (blob, bytes) = contextual_bytes(self.case, node).map_err(|source| {
                RecoveryExecutionError::Operational {
                    stage: super::RecoveryStage::MaterializeFraming,
                    source,
                }
            })?;
            let digest = blob
                .strip_prefix("sha256:")
                .ok_or(RecoveryError::InvariantFailure)?;
            if bytes.len() > PAGE_BYTES || !negatives.push(origin, bytes.len(), digest) {
                complete = false;
                break;
            }
            let Some(left) = probe.remaining.checked_sub(
                each.checked_mul(bytes.len())
                    .and_then(|cost| cost.checked_add(pair_cost.checked_mul(bytes.len() / 2)?))
                    .ok_or(RecoveryError::InvariantFailure)?,
            ) else {
                complete = false;
                break;
            };
            probe.remaining = left;
            if pairs {
                for pair in bytes.as_chunks::<2>().0 {
                    if probe.check_frame(pair, 0)? || probe.limited {
                        complete = false;
                        break 'inputs;
                    }
                }
            }
            for byte in bytes {
                let seen = checked
                    .get_mut(usize::from(*byte))
                    .ok_or(RecoveryError::InvariantFailure)?;
                // No depth is available to this fast path. Any transform
                // proposal therefore requires the ordinary framed witness
                if !*seen && (probe.check_frame(std::slice::from_ref(byte), 0)? || probe.limited) {
                    complete = false;
                    break 'inputs;
                }
                *seen = true;
            }
        }
        if self
            .coordinator
            .charge_case_work(available - probe.remaining)
            != BudgetCheck::WithinBudget
        {
            return Err(RecoveryError::InvariantFailure.into());
        }
        Ok((complete && negatives.runs > 0).then_some(negatives))
    }
}
