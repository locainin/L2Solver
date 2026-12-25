use super::verify::family_coverage;
use crate::workbench::recovery_executor::{
    RecoveryExecutionError,
    relational::{
        DecodedFrameOutput, check_cancelled, operational, record_gate::SchemaPlan, reserve_exact,
        reserve_executor_memory,
    },
};
use l2_workbench::{
    job::{Job, MemoryBudget, MemoryLease},
    protocol::{ByteRange, RecordSchema, RecordSchemaProposalLimits},
    recovery::RecoveryError,
};
use std::sync::Arc;

pub(super) const MAX_SELECTORS: usize = 8;
pub(super) const MAX_VALUES: usize = 4;
pub(super) const MAX_SELECTOR_WIDTH: usize = 4;
pub(super) const MAX_WITNESSES: usize = 2 + MAX_SELECTORS * MAX_VALUES * 2;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::workbench::recovery_executor::relational) struct StructuralWitness {
    pub(in crate::workbench::recovery_executor::relational) schema: RecordSchema,
    pub(in crate::workbench::recovery_executor::relational) frame_indices: Arc<[usize]>,
    #[serde(default)]
    pub(in crate::workbench::recovery_executor::relational) family: bool,
    #[serde(skip)]
    capture_memory: Option<Arc<MemoryLease>>,
}

#[cfg_attr(test, derive(Clone))]
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::workbench::recovery_executor::relational) struct FamilySelector {
    pub(in crate::workbench::recovery_executor::relational) range: ByteRange,
    pub(in crate::workbench::recovery_executor::relational) values: Vec<Vec<u8>>,
}

#[cfg_attr(test, derive(Clone))]
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::workbench::recovery_executor::relational) struct StructuralEvidence {
    pub(in crate::workbench::recovery_executor::relational) witnesses: Vec<StructuralWitness>,
    pub(in crate::workbench::recovery_executor::relational) family_selectors: Vec<FamilySelector>,
    #[serde(skip)]
    capture_memory: Option<Arc<MemoryLease>>,
}

impl StructuralEvidence {
    pub(in crate::workbench::recovery_executor::relational) fn release_capture_admission(
        &mut self,
    ) {
        // The completed cohort admission now covers these same retained allocations
        self.capture_memory = None;
        for witness in &mut self.witnesses {
            witness.capture_memory = None;
        }
    }
}

pub(in crate::workbench::recovery_executor::relational) fn capture_witness(
    schema: &RecordSchema,
    indices: &[usize],
    memory: Option<&MemoryBudget>,
    maximum: usize,
) -> Result<Option<StructuralWitness>, RecoveryExecutionError> {
    let Some(memory) = memory else {
        return Ok(None);
    };
    let retained = indices
        .len()
        .checked_mul(size_of::<usize>())
        .and_then(|bytes| {
            bytes.checked_add(size_of::<StructuralWitness>() + size_of::<RecordSchema>() + 64)
        })
        .ok_or(RecoveryError::InvalidCheckpoint)?;
    if retained > maximum {
        return Ok(None);
    }
    // The temporary vector overlaps the immutable shared slice during construction
    let temporary = retained
        .checked_add(
            indices
                .len()
                .checked_mul(size_of::<usize>())
                .ok_or(RecoveryError::InvalidCheckpoint)?,
        )
        .ok_or(RecoveryError::InvalidCheckpoint)?;
    let mut lease =
        reserve_executor_memory(memory, temporary, "structural witness admission failed")?;
    let mut frame_indices = reserve_exact(indices.len(), "structural witness allocation failed")?;
    frame_indices.extend_from_slice(indices);
    let frame_indices: Arc<[usize]> = Arc::from(frame_indices);
    lease
        .try_resize(u64::try_from(retained).map_err(|_| RecoveryError::InvalidCheckpoint)?)
        .map_err(|error| operational("structural witness admission failed", error))?;
    Ok(Some(StructuralWitness {
        schema: schema.clone(),
        frame_indices,
        family: false,
        capture_memory: Some(Arc::new(lease)),
    }))
}

pub(in crate::workbench::recovery_executor::relational::record_gate) fn capture_evidence(
    frames: &[DecodedFrameOutput],
    plan: &SchemaPlan,
    witnesses: &[StructuralWitness],
    job: Option<&Job>,
    memory: Option<&MemoryBudget>,
    maximum: usize,
) -> Result<Option<StructuralEvidence>, RecoveryExecutionError> {
    let Some(memory) = memory else {
        return Ok(None);
    };
    if witnesses.len() > MAX_WITNESSES || witnesses.is_empty() {
        return Ok(None);
    }
    let has_family = witnesses.iter().any(|witness| witness.family);
    let wrapper_bytes = witnesses
        .len()
        .checked_mul(size_of::<StructuralWitness>())
        .and_then(|bytes| bytes.checked_add(size_of::<StructuralEvidence>() + 64))
        .and_then(|bytes| {
            bytes.checked_add(if has_family {
                MAX_SELECTORS
                    * (size_of::<FamilySelector>()
                        + MAX_VALUES * (size_of::<Vec<u8>>() + MAX_SELECTOR_WIDTH))
            } else {
                0
            })
        })
        .ok_or(RecoveryError::InvalidCheckpoint)?;
    let total_bytes = witnesses
        .iter()
        .try_fold(wrapper_bytes, |total, witness| {
            witness
                .frame_indices
                .len()
                .checked_mul(size_of::<usize>())
                .and_then(|bytes| total.checked_add(bytes))
                .and_then(|bytes| bytes.checked_add(size_of::<RecordSchema>()))
        })
        .ok_or(RecoveryError::InvalidCheckpoint)?;
    if total_bytes > maximum {
        return Ok(None);
    }
    let lease = reserve_executor_memory(
        memory,
        wrapper_bytes,
        "structural evidence admission failed",
    )?;
    let has_uniform = witnesses
        .iter()
        .any(|witness| !witness.family && covers_all(witness, frames.len()));
    if !has_family {
        if witnesses
            .iter()
            .any(|witness| !covers_all(witness, frames.len()))
        {
            return Ok(None);
        }
        return Ok(Some(StructuralEvidence {
            witnesses: witnesses.to_vec(),
            family_selectors: Vec::new(),
            capture_memory: Some(Arc::new(lease)),
        }));
    }
    if !has_uniform && (plan.has_unassigned_family_messages || !plan.family_search_complete) {
        return Ok(None);
    }
    let max_field_offset = plan_max_field_offset(plan);
    let Some(family_selectors) = capture_family_selectors(plan, frames, max_field_offset, job)?
    else {
        return Ok(None);
    };
    let evidence = StructuralEvidence {
        witnesses: witnesses.to_vec(),
        family_selectors,
        capture_memory: Some(Arc::new(lease)),
    };
    if !family_coverage(&evidence, frames, max_field_offset, job, !has_uniform)? {
        return Ok(None);
    }
    Ok(Some(evidence))
}

fn plan_max_field_offset(plan: &SchemaPlan) -> usize {
    // Selectors were discovered under the widest field-offset limit used by this plan
    plan.alternatives
        .iter()
        .map(|alternative| alternative.limits.max_field_offset)
        .max()
        .unwrap_or_else(|| RecordSchemaProposalLimits::default().max_field_offset)
}

fn capture_family_selectors(
    plan: &SchemaPlan,
    frames: &[DecodedFrameOutput],
    max_field_offset: usize,
    job: Option<&Job>,
) -> Result<Option<Vec<FamilySelector>>, RecoveryExecutionError> {
    let Some(selectors) = plan
        .details
        .pointer("/family/family_analysis/selectors")
        .and_then(serde_json::Value::as_array)
    else {
        return Ok(None);
    };
    if selectors.is_empty() || selectors.len() > MAX_SELECTORS {
        return Ok(None);
    }
    let mut family_selectors = reserve_exact(selectors.len(), "family witness allocation failed")?;
    for selector in selectors {
        check_cancelled(job)?;
        let Some(start) = selector
            .pointer("/range/start")
            .and_then(serde_json::Value::as_u64)
            .and_then(|value| usize::try_from(value).ok())
        else {
            return Ok(None);
        };
        let Some(end) = selector
            .pointer("/range/end")
            .and_then(serde_json::Value::as_u64)
            .and_then(|value| usize::try_from(value).ok())
        else {
            return Ok(None);
        };
        let range = ByteRange { start, end };
        if !valid_range(range, max_field_offset) {
            return Ok(None);
        }
        let Some(families) = selector
            .get("families")
            .and_then(serde_json::Value::as_array)
        else {
            return Ok(None);
        };
        if families.is_empty() || families.len() > MAX_VALUES {
            return Ok(None);
        }
        let Some(values) = capture_family_values(families, frames, range, job)? else {
            return Ok(None);
        };
        family_selectors.push(FamilySelector { range, values });
    }
    Ok(Some(family_selectors))
}

fn capture_family_values(
    families: &[serde_json::Value],
    frames: &[DecodedFrameOutput],
    range: ByteRange,
    job: Option<&Job>,
) -> Result<Option<Vec<Vec<u8>>>, RecoveryExecutionError> {
    let mut values = reserve_exact(families.len(), "family value allocation failed")?;
    for family in families {
        check_cancelled(job)?;
        let Some(sample) = family
            .get("training_samples")
            .and_then(serde_json::Value::as_array)
            .and_then(|samples| samples.first())
            .and_then(serde_json::Value::as_u64)
        else {
            return Ok(None);
        };
        let mut found = None;
        for frame in frames {
            check_cancelled(job)?;
            if frame.input_node_id == sample {
                found = Some(frame);
                break;
            }
        }
        let Some(frame) = found else {
            return Ok(None);
        };
        let Some(value) = frame.bytes.get(range.start..range.end) else {
            return Ok(None);
        };
        if values
            .iter()
            .any(|saved: &Vec<u8>| saved.as_slice() == value)
        {
            return Ok(None);
        }
        values.push(value.to_vec());
    }
    Ok(Some(values))
}

pub(super) fn covers_all(witness: &StructuralWitness, length: usize) -> bool {
    witness.frame_indices.iter().copied().eq(0..length)
}

pub(super) const fn valid_range(range: ByteRange, max_field_offset: usize) -> bool {
    range.start <= max_field_offset
        && range.end > range.start
        && range.end - range.start <= MAX_SELECTOR_WIDTH
}

#[cfg(test)]
mod regression_tests {
    use super::*;

    #[test]
    fn selector_range_follows_the_configured_field_offset() {
        let late = ByteRange { start: 16, end: 18 };
        // The selector bound follows the schema field-offset limit rather than a fixed offset
        assert!(valid_range(late, 20));
        assert!(!valid_range(late, 15));
        assert!(!valid_range(ByteRange { start: 0, end: 5 }, 20));
        assert!(!valid_range(ByteRange { start: 2, end: 2 }, 20));
    }
}
