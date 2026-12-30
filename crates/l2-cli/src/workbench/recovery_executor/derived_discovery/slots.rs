//! Checkpoints retain the omission ledger. Rebuild its indexes on demand

use super::{
    DerivedDiscovery,
    drain::{invalid_work, operational},
};
use crate::workbench::recovery_executor::{RecoveryExecutionError, RecoveryOmission};
use l2_workbench::recovery::RecoveryError;
use std::collections::HashMap;

#[derive(Default)]
pub(super) struct OmissionSlots {
    indexed: usize,
    sources: HashMap<String, usize>,
    receipts: HashMap<u64, usize>,
}

impl OmissionSlots {
    // Slots are append-only while work is live. Converting an unresolved
    // interval to an unsampled one preserves its receipt and slot
    fn extend(&mut self, items: &[RecoveryOmission]) -> Result<(), RecoveryExecutionError> {
        let remaining = items
            .get(self.indexed..)
            .ok_or(RecoveryError::InvariantFailure)?;
        for item in remaining {
            match item {
                RecoveryOmission::FramingDiscoveryInputs {
                    source_id: Some(source),
                    ..
                } => {
                    self.sources.try_reserve(1).map_err(|error| {
                        operational("framing coverage index allocation failed", error)
                    })?;
                    self.sources.insert(source.clone(), self.indexed);
                }
                RecoveryOmission::RecordDiscoveryInputs { examples, .. }
                | RecoveryOmission::RecordDiscoveryLearningSample { examples, .. } => {
                    if let [details] = examples.as_slice()
                        && let Some(receipt) = details
                            .get("receipt_node")
                            .and_then(serde_json::Value::as_u64)
                    {
                        self.receipts.try_reserve(1).map_err(|error| {
                            operational("record coverage index allocation failed", error)
                        })?;
                        self.receipts.insert(receipt, self.indexed);
                    }
                }
                _ => {}
            }
            self.indexed += 1;
        }
        Ok(())
    }
}

impl DerivedDiscovery {
    pub(in crate::workbench::recovery_executor) fn record_slot(
        &mut self,
        omissions: &[RecoveryOmission],
        receipt: u64,
    ) -> Result<Option<usize>, RecoveryExecutionError> {
        self.slots.extend(omissions)?;
        Ok(self.slots.receipts.get(&receipt).copied())
    }

    pub(in crate::workbench::recovery_executor) fn flush_omissions(
        &mut self,
        omissions: &mut Vec<RecoveryOmission>,
    ) -> Result<(), RecoveryExecutionError> {
        if self.omission_counts.is_empty() {
            return Ok(());
        }
        self.slots.extend(omissions)?;
        let pending = std::mem::take(&mut self.omission_counts);
        for (source_id, reasons) in pending {
            let count = reasons
                .values()
                .try_fold(0_usize, |sum, value| sum.checked_add(*value))
                .ok_or_else(|| invalid_work("derived omission count overflowed"))?;
            // Derived limits retain a source and exact reason totals only.
            // Per-occurrence record intervals stay independent of this map
            if let Some(&slot) = self.slots.sources.get(&source_id) {
                let Some(RecoveryOmission::FramingDiscoveryInputs {
                    omitted_runs,
                    reason_counts,
                    ..
                }) = omissions.get_mut(slot)
                else {
                    return Err(RecoveryError::InvariantFailure.into());
                };
                *omitted_runs = omitted_runs
                    .checked_add(count)
                    .ok_or_else(|| invalid_work("derived omission total overflowed"))?;
                for (reason, amount) in reasons {
                    let total = reason_counts.entry(reason).or_default();
                    *total = total
                        .checked_add(amount)
                        .ok_or_else(|| invalid_work("derived omission reason overflowed"))?;
                }
            } else {
                omissions.try_reserve(1).map_err(|error| {
                    operational("derived framing omission allocation failed", error)
                })?;
                omissions.push(RecoveryOmission::FramingDiscoveryInputs {
                    source_id: Some(source_id),
                    omitted_runs: count,
                    reason_counts: reasons,
                });
            }
        }
        Ok(())
    }
}
