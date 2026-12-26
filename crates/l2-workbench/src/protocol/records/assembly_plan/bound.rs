use super::super::{
    RecordError, RecordGroupReceipt, RecordInput,
    assemble::{finish_receipt_identity, materialize_layout},
};
use super::{
    CompiledModel, RecordAssemblyBindStats, RecordAssemblyModelStatus, RecordAssemblyPlan,
    SharedInputExpectation,
};
use std::fmt;

#[derive(Clone, Copy)]
pub(super) enum SharedInputMismatch {
    Length,
    Prefix { offset: usize },
}

pub(super) struct SharedInputChecks {
    pub(super) mismatches: Vec<Option<SharedInputMismatch>>,
    pub(super) prefix_bytes_checked: usize,
    pub(super) checks: usize,
    pub(super) all_match: bool,
}

pub(super) fn check_shared_inputs(
    expectations: &[SharedInputExpectation],
    inputs: &[RecordInput<'_>],
) -> Result<SharedInputChecks, RecordError> {
    let mut mismatches = Vec::new();
    mismatches
        .try_reserve_exact(expectations.len())
        .map_err(|_| RecordError::AllocationFailed)?;
    let mut prefix_bytes_checked = 0_usize;
    let mut all_match = true;
    for expected in expectations {
        let input = inputs
            .get(expected.global_input_index)
            .ok_or(RecordError::InvalidReport)?;
        let mismatch = if input.bytes.len() == expected.length {
            let actual_prefix = input
                .bytes
                .get(..expected.preserved_prefix.len())
                .ok_or(RecordError::InvalidReport)?;
            let mismatch = expected
                .preserved_prefix
                .iter()
                .zip(actual_prefix)
                .position(|(expected_byte, actual_byte)| expected_byte != actual_byte);
            let checked_bytes = mismatch.map_or(expected.preserved_prefix.len(), |offset| {
                offset.saturating_add(1)
            });
            prefix_bytes_checked = prefix_bytes_checked.saturating_add(checked_bytes);
            mismatch.map(|offset| SharedInputMismatch::Prefix { offset })
        } else {
            Some(SharedInputMismatch::Length)
        };
        all_match &= mismatch.is_none();
        mismatches.push(mismatch);
    }
    Ok(SharedInputChecks {
        mismatches,
        prefix_bytes_checked,
        checks: expectations.len(),
        all_match,
    })
}

pub(super) fn resolve_model_statuses(
    models: &[CompiledModel],
    shared_inputs: &[SharedInputExpectation],
    mismatches: &[Option<SharedInputMismatch>],
    all_inputs_match: bool,
) -> Result<(Vec<RecordAssemblyModelStatus>, usize), RecordError> {
    let mut statuses = Vec::new();
    statuses
        .try_reserve_exact(models.len())
        .map_err(|_| RecordError::AllocationFailed)?;
    let mut input_checks = 0_usize;
    for model in models {
        let (status, checks) = if all_inputs_match {
            (RecordAssemblyModelStatus::Ready, 0)
        } else {
            model_status(model, shared_inputs, mismatches)?
        };
        input_checks = input_checks.saturating_add(checks);
        statuses.push(status);
    }
    Ok((statuses, input_checks))
}

pub(super) fn ready_layouts(
    models: &[CompiledModel],
    statuses: &[RecordAssemblyModelStatus],
    layout_count: usize,
    all_inputs_match: bool,
) -> Result<(Vec<bool>, usize), RecordError> {
    let mut available = Vec::new();
    available
        .try_reserve_exact(layout_count)
        .map_err(|_| RecordError::AllocationFailed)?;
    available.resize(layout_count, all_inputs_match);
    if all_inputs_match {
        return Ok((available, 0));
    }

    let mut membership_checks = 0_usize;
    for (model, status) in models.iter().zip(statuses) {
        if *status != RecordAssemblyModelStatus::Ready {
            continue;
        }
        for group in &model.groups {
            membership_checks = membership_checks.saturating_add(1);
            let Some(is_available) = available.get_mut(group.layout_id) else {
                return Err(RecordError::InvalidReport);
            };
            *is_available = true;
        }
    }
    Ok((available, membership_checks))
}

fn model_status(
    model: &CompiledModel,
    shared_inputs: &[SharedInputExpectation],
    input_mismatches: &[Option<SharedInputMismatch>],
) -> Result<(RecordAssemblyModelStatus, usize), RecordError> {
    let mut checks = 0_usize;
    for compiled in &model.inputs {
        checks = checks.saturating_add(1);
        shared_inputs
            .get(compiled.shared_input_index)
            .ok_or(RecordError::InvalidReport)?;
        let mismatch = input_mismatches
            .get(compiled.shared_input_index)
            .ok_or(RecordError::InvalidReport)?;
        match mismatch {
            Some(SharedInputMismatch::Length) => {
                return Ok((
                    RecordAssemblyModelStatus::InputLengthMismatch {
                        input_index: compiled.global_input_index,
                    },
                    checks,
                ));
            }
            Some(SharedInputMismatch::Prefix { offset })
                if *offset < compiled.expected_prefix_length =>
            {
                return Ok((
                    RecordAssemblyModelStatus::PreservedHeaderMismatch {
                        input_index: compiled.global_input_index,
                    },
                    checks,
                ));
            }
            None | Some(SharedInputMismatch::Prefix { .. }) => {}
        }
    }
    Ok((RecordAssemblyModelStatus::Ready, checks))
}

/// Candidate-bound view of a compiled plan
pub struct BoundRecordAssemblyPlan<'plan, 'input> {
    pub(super) plan: &'plan RecordAssemblyPlan,
    pub(super) inputs: &'plan [RecordInput<'input>],
    pub(super) model_statuses: Vec<RecordAssemblyModelStatus>,
    pub(super) available_layouts: Vec<bool>,
    pub(super) layout_digests: Vec<Option<String>>,
    pub(super) stats: RecordAssemblyBindStats,
}

impl fmt::Debug for BoundRecordAssemblyPlan<'_, '_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BoundRecordAssemblyPlan")
            .field("input_count", &self.inputs.len())
            .field("model_statuses", &self.model_statuses)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl BoundRecordAssemblyPlan<'_, '_> {
    /// Return the status for one frozen semantic model
    #[must_use]
    pub fn model_status(&self, model_index: usize) -> Option<RecordAssemblyModelStatus> {
        self.model_statuses.get(model_index).copied()
    }

    /// Return the number of semantic groups if the model's headers and lengths match
    #[must_use]
    pub fn model_group_count(&self, model_index: usize) -> Option<usize> {
        self.model_status(model_index)
            .filter(|status| *status == RecordAssemblyModelStatus::Ready)?;
        self.plan
            .models
            .get(model_index)
            .map(|model| model.groups.len())
    }

    /// Return one physical layout ID for a ready model group
    #[must_use]
    pub fn layout_id(&self, model_index: usize, group_index: usize) -> Option<usize> {
        self.model_status(model_index)
            .filter(|status| *status == RecordAssemblyModelStatus::Ready)?;
        self.plan
            .models
            .get(model_index)?
            .groups
            .get(group_index)
            .map(|group| group.layout_id)
    }

    /// Return a referenced layout's output length before copying its payload bytes
    #[must_use]
    pub fn layout_output_length(&self, layout_id: usize) -> Option<usize> {
        self.available_layouts
            .get(layout_id)
            .copied()
            .filter(|available| *available)?;
        self.plan
            .layouts
            .get(layout_id)
            .map(|layout| layout.output_length)
    }

    /// Materialize one current-candidate layout and compute its fresh digest
    ///
    /// The returned buffer is owned by the caller so rejected alternatives need not accumulate
    /// in the bound plan
    ///
    /// # Errors
    /// Rejects unknown layouts, layouts with no ready model, invalid source ranges, and allocation
    /// failure
    pub fn materialize(
        &mut self,
        layout_id: usize,
    ) -> Result<RecordAssemblyMaterializedLayout, RecordError> {
        let layout = self
            .plan
            .layouts
            .get(layout_id)
            .ok_or(RecordError::InvalidReport)?;
        if !self
            .available_layouts
            .get(layout_id)
            .copied()
            .unwrap_or(false)
        {
            return Err(RecordError::InvalidReport);
        }
        let bytes = materialize_layout(self.inputs, &layout.parts, layout.output_length)?;
        let sha256 = crate::sha256(&bytes);
        let Some(digest) = self.layout_digests.get_mut(layout_id) else {
            return Err(RecordError::InvalidReport);
        };
        if digest.is_none() {
            self.stats.materialized_layouts = self.stats.materialized_layouts.saturating_add(1);
        }
        *digest = Some(sha256.clone());
        self.stats.materialized_bytes = self.stats.materialized_bytes.saturating_add(bytes.len());
        self.stats.hashed_bytes = self.stats.hashed_bytes.saturating_add(bytes.len());
        Ok(RecordAssemblyMaterializedLayout { bytes, sha256 })
    }

    /// Return one model-specific receipt carrying a shared layout's fresh output identity
    ///
    /// # Errors
    /// Rejects a non-ready model, unknown group, or output from another physical layout
    pub fn group_receipt(
        &self,
        model_index: usize,
        group_index: usize,
    ) -> Result<RecordGroupReceipt, RecordError> {
        if self.model_status(model_index) != Some(RecordAssemblyModelStatus::Ready) {
            return Err(RecordError::InvalidReport);
        }
        let group = self
            .plan
            .models
            .get(model_index)
            .and_then(|model| model.groups.get(group_index))
            .ok_or(RecordError::InvalidReport)?;
        let output_sha256 = self
            .layout_digests
            .get(group.layout_id)
            .and_then(Option::as_deref)
            .ok_or(RecordError::InvalidReport)?;
        let output_length = self
            .plan
            .layouts
            .get(group.layout_id)
            .ok_or(RecordError::InvalidReport)?
            .output_length;
        let mut receipt = group.receipt.clone();
        finish_receipt_identity(&mut receipt, output_length, output_sha256);
        Ok(receipt)
    }

    /// Return work counters accumulated by this candidate binding
    #[must_use]
    pub const fn stats(&self) -> &RecordAssemblyBindStats {
        &self.stats
    }
}

/// Fresh bytes and digest for one physical layout in a bound candidate
pub struct RecordAssemblyMaterializedLayout {
    bytes: Vec<u8>,
    sha256: String,
}

impl fmt::Debug for RecordAssemblyMaterializedLayout {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecordAssemblyMaterializedLayout")
            .field("byte_length", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

impl RecordAssemblyMaterializedLayout {
    /// Return the exact assembled payload bytes
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Return the SHA-256 computed from these exact assembled bytes
    #[must_use]
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
}
