use super::super::{
    ParsedRecord, RecordAssemblyInput, RecordError, RecordGroupReceipt, RecordInput, RecordLimits,
};
use crate::sha256;

/// Parse metadata needed to prepare one shared physical assembly layout
pub(in crate::protocol::records) struct RecordMetadataInput<'a> {
    pub(in crate::protocol::records) input_index: usize,
    pub(in crate::protocol::records) input_length: usize,
    pub(in crate::protocol::records) records: &'a [ParsedRecord],
}

/// One payload range in an ordered physical assembly layout
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(in crate::protocol::records) struct PhysicalPart {
    pub(in crate::protocol::records) input_index: usize,
    pub(in crate::protocol::records) start: usize,
    pub(in crate::protocol::records) end: usize,
}

/// Semantic receipt and byte ranges for one prepared identifier group
pub(in crate::protocol::records) struct PreparedGroup {
    pub(in crate::protocol::records) receipt: RecordGroupReceipt,
    pub(in crate::protocol::records) layout: Vec<PhysicalPart>,
    pub(in crate::protocol::records) output_length: usize,
}

/// All group layouts and report accounting prepared without copying payload bytes
pub(in crate::protocol::records) struct PreparedRecordGroups {
    pub(in crate::protocol::records) input_length: usize,
    pub(in crate::protocol::records) output_bytes: usize,
    pub(in crate::protocol::records) report_bytes: usize,
    pub(in crate::protocol::records) groups: Vec<PreparedGroup>,
}

/// Bounds plan-specific workspaces while reusing canonical record preparation
pub(in crate::protocol::records) struct AssemblyPlanBudget<'a> {
    retained: usize,
    workspace: usize,
    pub(super) maximum: usize,
    control: Option<&'a mut dyn FnMut(usize) -> Result<(), RecordError>>,
}

impl<'a> AssemblyPlanBudget<'a> {
    pub(in crate::protocol::records) fn new(
        retained_bytes: usize,
        maximum_bytes: usize,
        control: Option<&'a mut dyn FnMut(usize) -> Result<(), RecordError>>,
    ) -> Result<Self, RecordError> {
        let budget = Self {
            retained: retained_bytes,
            workspace: 0,
            maximum: maximum_bytes,
            control,
        };
        budget.check_additional(0)?;
        Ok(budget)
    }

    pub(in crate::protocol::records) fn charge_workspace(
        &mut self,
        bytes: usize,
    ) -> Result<(), RecordError> {
        self.check_additional(bytes)?;
        self.checkpoint(bytes)?;
        self.workspace = self.workspace.saturating_add(bytes);
        Ok(())
    }

    pub(in crate::protocol::records) fn retain(&mut self, bytes: usize) -> Result<(), RecordError> {
        self.check_additional(bytes)?;
        self.checkpoint(bytes)?;
        self.retained = self.retained.saturating_add(bytes);
        Ok(())
    }

    pub(in crate::protocol::records) const fn release_workspace(&mut self, bytes: usize) {
        self.workspace = self.workspace.saturating_sub(bytes);
    }

    pub(in crate::protocol::records) fn checkpoint(
        &mut self,
        bytes: usize,
    ) -> Result<(), RecordError> {
        if let Some(control) = &mut self.control {
            control(bytes)?;
        }
        Ok(())
    }

    pub(super) const fn is_controlled(&self) -> bool {
        self.control.is_some()
    }

    pub(in crate::protocol::records) const fn overflow_error(&self) -> RecordError {
        RecordError::PlanTooLarge {
            bytes: usize::MAX,
            maximum: self.maximum,
        }
    }

    fn check_additional(&self, bytes: usize) -> Result<(), RecordError> {
        let Some(projected) = self
            .retained
            .checked_add(self.workspace)
            .and_then(|total| total.checked_add(bytes))
        else {
            return Err(RecordError::PlanTooLarge {
                bytes: usize::MAX,
                maximum: self.maximum,
            });
        };
        if projected > self.maximum {
            return Err(RecordError::PlanTooLarge {
                bytes: projected,
                maximum: self.maximum,
            });
        }
        Ok(())
    }
}

pub(super) fn charge_report_bytes(
    used: &mut usize,
    additional: usize,
    limits: RecordLimits,
    plan_budget: &mut Option<&mut AssemblyPlanBudget>,
) -> Result<(), RecordError> {
    let total = used
        .checked_add(additional)
        .ok_or(RecordError::ReportTooLarge {
            bytes: usize::MAX,
            maximum: limits.max_report_bytes,
        })?;
    if total > limits.max_report_bytes {
        return Err(RecordError::ReportTooLarge {
            bytes: total,
            maximum: limits.max_report_bytes,
        });
    }
    if let Some(budget) = plan_budget.as_deref_mut() {
        budget.charge_workspace(additional)?;
    }
    *used = total;
    Ok(())
}

pub(super) fn checkpoint_plan_budget(
    budget: &mut Option<&mut AssemblyPlanBudget<'_>>,
    bytes: usize,
) -> Result<(), RecordError> {
    if let Some(budget) = budget.as_deref_mut() {
        budget.checkpoint(bytes)?;
    }
    Ok(())
}

/// Materialize one prepared layout through the same byte-range path used by the public assembler
pub(in crate::protocol::records) trait LayoutInputs {
    fn source_bytes(&self, input_index: usize) -> Option<&[u8]>;
}

impl LayoutInputs for [RecordAssemblyInput<'_>] {
    fn source_bytes(&self, input_index: usize) -> Option<&[u8]> {
        self.get(input_index).map(|input| input.bytes)
    }
}

impl LayoutInputs for [RecordInput<'_>] {
    fn source_bytes(&self, input_index: usize) -> Option<&[u8]> {
        self.get(input_index).map(|input| input.bytes)
    }
}

pub(in crate::protocol::records) fn materialize_layout<I: LayoutInputs + ?Sized>(
    inputs: &I,
    layout: &[PhysicalPart],
    output_length: usize,
) -> Result<Vec<u8>, RecordError> {
    let mut output = Vec::new();
    output
        .try_reserve_exact(output_length)
        .map_err(|_| RecordError::AllocationFailed)?;
    for part in layout {
        let input = inputs
            .source_bytes(part.input_index)
            .ok_or(RecordError::InvalidReport)?;
        let payload = input
            .get(part.start..part.end)
            .ok_or(RecordError::InvalidReport)?;
        output.extend_from_slice(payload);
    }
    if output.len() != output_length {
        return Err(RecordError::InvalidReport);
    }
    Ok(output)
}

pub(super) fn finish_receipt(receipt: &mut RecordGroupReceipt, output: &[u8]) {
    receipt.output_length = Some(output.len());
    receipt.output_sha256 = Some(sha256(output));
}

pub(in crate::protocol::records) fn finish_receipt_identity(
    receipt: &mut RecordGroupReceipt,
    output_length: usize,
    output_sha256: &str,
) {
    receipt.output_length = Some(output_length);
    receipt.output_sha256 = Some(output_sha256.to_owned());
}
