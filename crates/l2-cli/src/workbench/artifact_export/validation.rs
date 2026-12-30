//! Verify structural evidence and cache format decisions for shared byte inputs

mod structures;

pub(super) use structures::{add_validated_inputs, add_validated_png_structures};

use super::selection::ExportSpec;
use l2_workbench::{
    artifact::{
        ArtifactBoundaryEvidence, ArtifactValidationFormat, ArtifactValidationOutcome,
        ArtifactValidator, FileRange,
    },
    job::{MemoryBudget, MemoryClass, MemoryError, MemoryLease},
};
use serde::Serialize;
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StructuralValidationStatus {
    NotChecked,
    Validated,
    Rejected,
    BoundaryUnproven,
    Unsupported,
    Omitted,
    Unknown,
}

impl StructuralValidationStatus {
    pub const fn human_label(self) -> &'static str {
        match self {
            Self::NotChecked => "not checked",
            Self::Validated => "validated",
            Self::Rejected => "rejected",
            Self::BoundaryUnproven => "boundary unproven",
            Self::Unsupported => "unsupported",
            Self::Omitted => "omitted",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StructuralValidation {
    NotChecked,
    Validated {
        format: &'static str,
        evidence_node: Option<u64>,
    },
    NonValidated {
        status: StructuralValidationStatus,
        format: Option<&'static str>,
        evidence_node: Option<u64>,
    },
}

impl StructuralValidation {
    pub(super) const fn not_checked() -> Self {
        Self::NotChecked
    }

    pub(super) const fn validated(format: &'static str, evidence_node: Option<u64>) -> Self {
        Self::Validated {
            format,
            evidence_node,
        }
    }

    pub(super) fn outcome(
        status: StructuralValidationStatus,
        format: Option<&'static str>,
        evidence_node: Option<u64>,
    ) -> Self {
        match status {
            StructuralValidationStatus::NotChecked => Self::NotChecked,
            StructuralValidationStatus::Validated => Self::Validated {
                format: format.unwrap_or("unknown"),
                evidence_node,
            },
            status => Self::NonValidated {
                status,
                format,
                evidence_node,
            },
        }
    }

    pub const fn status(&self) -> StructuralValidationStatus {
        match self {
            Self::NotChecked => StructuralValidationStatus::NotChecked,
            Self::Validated { .. } => StructuralValidationStatus::Validated,
            Self::NonValidated { status, .. } => *status,
        }
    }

    pub const fn format(&self) -> Option<&'static str> {
        match self {
            Self::NotChecked => None,
            Self::Validated { format, .. } => Some(*format),
            Self::NonValidated { format, .. } => *format,
        }
    }

    pub(super) const fn evidence_node(&self) -> Option<u64> {
        match self {
            Self::Validated { evidence_node, .. } | Self::NonValidated { evidence_node, .. } => {
                *evidence_node
            }
            Self::NotChecked => None,
        }
    }
}

pub(super) fn retain_validation_attempt(
    specs: &mut HashMap<u64, ExportSpec>,
    node_id: u64,
    validation: StructuralValidation,
) {
    let Some(spec) = specs.get_mut(&node_id) else {
        return;
    };
    if validation.status() == StructuralValidationStatus::Validated
        || spec.structural_validation.status() == StructuralValidationStatus::NotChecked
    {
        spec.structural_validation = validation;
    }
}

#[derive(Default)]
pub(super) struct SelectionWorkCache<'a> {
    text_by_blob: HashMap<&'a str, bool>,
    validation_by_blob_format: HashMap<(&'a str, &'static str), CachedValidation<'a>>,
    memory: Option<MemoryBudget>,
    #[cfg(test)]
    pub(super) counts: SelectionWorkCounts,
}

struct CachedValidation<'a> {
    outcome: ArtifactValidationOutcome<'a>,
    // The parser report drops before its shared charge
    _memory: Option<MemoryLease>,
}

#[cfg(test)]
#[derive(Default)]
pub(super) struct SelectionWorkCounts {
    pub(super) text_classifications: usize,
    pub(super) validation_calls: usize,
    pub(super) validation_cache_hits: usize,
}

impl<'a> SelectionWorkCache<'a> {
    pub(super) fn new(memory: Option<&MemoryBudget>) -> Self {
        Self {
            memory: memory.cloned(),
            ..Self::default()
        }
    }

    // Reuse the existing validation pass without decompressing during publication
    pub(super) fn zip_report(
        &self,
        blob_id: &'a str,
    ) -> Option<&l2_workbench::artifact::zip::ZipArtifactReport> {
        let key = (
            blob_id,
            validation_cache_label(ArtifactValidationFormat::Zip),
        );
        match &self.validation_by_blob_format.get(&key)?.outcome {
            ArtifactValidationOutcome::Validated {
                structure: l2_workbench::artifact::ArtifactStructure::Zip(report),
                ..
            } => Some(report),
            _ => None,
        }
    }

    pub(super) fn is_plain_text(&mut self, blob_id: &'a str, bytes: &'a [u8]) -> bool {
        if let Some(is_text) = self.text_by_blob.get(blob_id) {
            return *is_text;
        }

        let is_text = is_plain_utf8_text(bytes);
        self.text_by_blob.insert(blob_id, is_text);
        #[cfg(test)]
        {
            self.counts.text_classifications += 1;
        }
        is_text
    }

    pub(super) fn validate_as(
        &mut self,
        validator: &ArtifactValidator,
        blob_id: &'a str,
        format: ArtifactValidationFormat,
        bytes: &'a [u8],
    ) -> Result<&ArtifactValidationOutcome<'a>, MemoryError> {
        let key = (blob_id, validation_cache_label(format));
        match self.validation_by_blob_format.entry(key) {
            std::collections::hash_map::Entry::Occupied(entry) => {
                #[cfg(test)]
                {
                    self.counts.validation_cache_hits += 1;
                }
                Ok(&entry.into_mut().outcome)
            }
            std::collections::hash_map::Entry::Vacant(entry) => {
                let mut memory = self
                    .memory
                    .as_ref()
                    .map(|budget| budget.try_reserve(MemoryClass::Publication, 0))
                    .transpose()?;
                let outcome = if let Some(lease) = &mut memory {
                    validator.validate_as_with_memory(format, bytes, lease)?
                } else {
                    validator.validate_as(format, bytes)
                };
                #[cfg(test)]
                {
                    self.counts.validation_calls += 1;
                }
                Ok(&entry
                    .insert(CachedValidation {
                        outcome,
                        _memory: memory,
                    })
                    .outcome)
            }
        }
    }
}

pub(super) struct SelectionValidation<'context, 'case> {
    pub(super) validator: &'context ArtifactValidator,
    pub(super) work: &'context mut SelectionWorkCache<'case>,
}

impl<'case> SelectionValidation<'_, 'case> {
    pub(super) fn is_plain_text(&mut self, blob_id: &'case str, bytes: &'case [u8]) -> bool {
        self.work.is_plain_text(blob_id, bytes)
    }

    pub(super) fn validate_as(
        &mut self,
        blob_id: &'case str,
        format: ArtifactValidationFormat,
        bytes: &'case [u8],
    ) -> Result<&ArtifactValidationOutcome<'case>, MemoryError> {
        self.work
            .validate_as(self.validator, blob_id, format, bytes)
    }
}

const fn validation_cache_label(format: ArtifactValidationFormat) -> &'static str {
    match format {
        ArtifactValidationFormat::Der => "der",
        ArtifactValidationFormat::Elf => "elf",
        ArtifactValidationFormat::PortableExecutable => "portable_executable",
        ArtifactValidationFormat::Png => "png",
        ArtifactValidationFormat::Zip => "zip",
    }
}

pub(super) fn non_validated_structural_outcome(
    outcome: &ArtifactValidationOutcome<'_>,
    fallback: &'static str,
) -> StructuralValidation {
    let (status, format) = match outcome {
        ArtifactValidationOutcome::Validated { .. } => {
            (StructuralValidationStatus::Unknown, fallback)
        }
        ArtifactValidationOutcome::BoundaryUnproven { format, .. } => (
            StructuralValidationStatus::BoundaryUnproven,
            validation_format_label(*format, fallback),
        ),
        ArtifactValidationOutcome::Rejected { format, .. } => (
            StructuralValidationStatus::Rejected,
            validation_format_label(*format, fallback),
        ),
        ArtifactValidationOutcome::Unsupported { .. } => {
            (StructuralValidationStatus::Unsupported, fallback)
        }
        ArtifactValidationOutcome::Omitted { format, .. } => (
            StructuralValidationStatus::Omitted,
            (*format).map_or(fallback, |format| validation_format_label(format, fallback)),
        ),
    };
    StructuralValidation::outcome(status, Some(format), None)
}

pub(super) const fn complete_range(bytes: &[u8]) -> FileRange {
    FileRange {
        offset: 0,
        length: bytes.len(),
    }
}

fn is_exactly_validated(
    validator: &ArtifactValidator,
    format: ArtifactValidationFormat,
    bytes: &[u8],
    memory: Option<&MemoryBudget>,
) -> Result<bool, MemoryError> {
    let mut lease = memory
        .map(|budget| budget.try_reserve(MemoryClass::Publication, 0))
        .transpose()?;
    let outcome = if let Some(lease) = lease.as_mut() {
        validator.validate_as_with_memory(format, bytes, lease)?
    } else {
        validator.validate_as(format, bytes)
    };
    Ok(matches!(
        outcome,
        ArtifactValidationOutcome::Validated {
            format: validated_format,
            range,
            boundary,
            ..
        } if validated_format == format
            && range == complete_range(bytes)
            && boundary_matches_format(format, boundary)
    ))
}

pub(super) const fn boundary_matches_format(
    format: ArtifactValidationFormat,
    boundary: ArtifactBoundaryEvidence,
) -> bool {
    matches!(
        (format, boundary),
        (
            ArtifactValidationFormat::Der,
            ArtifactBoundaryEvidence::DerEncodedLength
        ) | (
            ArtifactValidationFormat::Png,
            ArtifactBoundaryEvidence::PngIend
        ) | (
            ArtifactValidationFormat::Zip,
            ArtifactBoundaryEvidence::ZipEndRecord
        )
    )
}

const fn validation_format_label(
    format: ArtifactValidationFormat,
    fallback: &'static str,
) -> &'static str {
    match format {
        ArtifactValidationFormat::Der => "der_structure",
        ArtifactValidationFormat::Png => "png_structure",
        ArtifactValidationFormat::Zip => "zip_structure",
        ArtifactValidationFormat::Elf | ArtifactValidationFormat::PortableExecutable => fallback,
    }
}

/// Return an extension only when the complete input passes its canonical parser
///
/// # Errors
/// Returns a shared-memory admission failure from a metered parser
pub fn validated_extension(
    bytes: &[u8],
    memory: Option<&MemoryBudget>,
) -> Result<Option<&'static str>, MemoryError> {
    let validator = ArtifactValidator::default();
    let detected_extension = {
        let mut lease = memory
            .map(|budget| budget.try_reserve(MemoryClass::Publication, 0))
            .transpose()?;
        let outcome = if let Some(lease) = lease.as_mut() {
            validator.validate_with_memory(bytes, lease)?
        } else {
            validator.validate(bytes)
        };
        match outcome {
            ArtifactValidationOutcome::Validated {
                format,
                range,
                boundary,
                ..
            } if range == complete_range(bytes) && boundary_matches_format(format, boundary) => {
                match format {
                    ArtifactValidationFormat::Png => Some("png"),
                    ArtifactValidationFormat::Zip => Some("zip"),
                    ArtifactValidationFormat::Der => Some("der"),
                    ArtifactValidationFormat::Elf
                    | ArtifactValidationFormat::PortableExecutable => None,
                }
            }
            ArtifactValidationOutcome::Validated { .. }
            | ArtifactValidationOutcome::BoundaryUnproven { .. }
            | ArtifactValidationOutcome::Rejected { .. }
            | ArtifactValidationOutcome::Unsupported { .. }
            | ArtifactValidationOutcome::Omitted { .. } => None,
        }
    };
    if detected_extension.is_some() {
        return Ok(detected_extension);
    }
    // The automatic report and lease are dropped before DER fallback starts
    Ok(
        is_exactly_validated(&validator, ArtifactValidationFormat::Der, bytes, memory)?
            .then_some("der"),
    )
}

fn is_plain_utf8_text(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|text| {
        text.chars()
            .all(|character| !character.is_control() || matches!(character, '\n' | '\r' | '\t'))
    })
}
