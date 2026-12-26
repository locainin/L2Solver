//! Public types, errors, and memory-admission helpers for embedded-object discovery

use crate::{
    artifact::{
        FileRange, PngError, PngLimits, lease,
        zip::{ZipArtifactError, ZipArtifactLimits},
    },
    job::{LeaseAllocError, MemoryError, MemoryLease},
};
use core::fmt;
use serde::{Deserialize, Serialize};

/// Resource policy for one embedded-object discovery pass
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct EmbeddedDiscoveryLimits {
    /// Maximum source positions scanned for markers and ZIP end boundaries
    ///
    /// PNG validation reads up to `png_limits.max_input_bytes` from each marker
    pub max_scan_bytes: usize,
    /// Maximum structural parser calls, including failed ZIP boundary attempts
    pub max_validation_attempts: usize,
    /// Maximum candidate results retained
    pub max_candidates: usize,
    /// Structural limits passed to the PNG parser
    pub png_limits: PngLimits,
    /// Archive limits passed to the ZIP parser
    pub zip_limits: ZipArtifactLimits,
    /// Shared ZIP expanded-byte budget across all candidate validation attempts
    pub max_zip_operation_expanded_bytes: usize,
}

/// Format selected by an embedded marker
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum EmbeddedFormat {
    /// Portable Network Graphics
    Png,
    /// ZIP archive
    Zip,
}

/// Structural facts returned by the existing format validators
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EmbeddedValidationEvidence {
    /// Checked PNG chunk layout and exact end marker
    Png {
        /// Number of chunks accepted by the structural parser
        chunk_count: usize,
        /// Exact source range of the IEND chunk
        iend_range: FileRange,
        /// Bytes after IEND in the original input
        trailing_range: Option<FileRange>,
    },
    /// Checked ZIP directory and member-work summary
    Zip {
        /// SHA-256 of the exact candidate archive bytes
        archive_sha256: String,
        /// Number of central-directory entries
        entry_count: usize,
        /// Successfully extracted expanded bytes
        expanded_byte_count: usize,
        /// Declared expanded bytes charged during validation
        expanded_work_byte_count: usize,
        /// Number of entries omitted by format or resource limits
        omitted_entry_count: usize,
    },
}

/// Why a marker candidate did not receive successful structural validation
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EmbeddedValidationFailure {
    /// Existing PNG parser rejected the candidate
    Png(PngError),
    /// Existing ZIP parser rejected the candidate
    Zip(ZipArtifactError),
    /// The configured validation-attempt budget was exhausted
    ValidationAttemptsExhausted,
    /// The shared parser-work budget was exhausted before validation completed
    ValidationWorkExhausted,
    /// The configured scan budget ended before a usable ZIP boundary was found
    ScanBudgetExhausted,
    /// ZIP entry count exceeded the limit before the directory could be parsed
    ZipEntryCountLimit {
        /// Entry count declared by the archive
        count: usize,
        /// Maximum entry count permitted for structural parsing
        maximum: usize,
    },
}

/// Marker candidate with the range considered and its structural result
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EmbeddedCandidate {
    /// Candidate format selected by its marker bytes
    pub format: EmbeddedFormat,
    /// Start offset of the marker in the supplied input
    pub offset: usize,
    /// Exact object range when validation succeeds; otherwise the range considered
    pub range: FileRange,
    /// Structural evidence or the reason validation did not succeed
    pub validation: Result<EmbeddedValidationEvidence, EmbeddedValidationFailure>,
}

/// Candidates omitted because a configured discovery budget was reached
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct EmbeddedDiscoveryOmissions {
    /// Marker candidates not retained after reaching the output limit
    pub output_candidate_count: usize,
    /// Retained marker candidates without a complete validation attempt
    pub unvalidated_candidate_count: usize,
    /// ZIP candidates stopped before directory parsing by the entry-count limit
    pub zip_entry_count_limited: usize,
    /// Input bytes beyond the scan limit
    pub unscanned_range: Option<FileRange>,
}

/// Embedded candidates and explicit work/output omissions
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EmbeddedDiscoveryReport {
    /// Marker candidates in source order
    pub candidates: Vec<EmbeddedCandidate>,
    /// Input range searched for marker bytes
    pub scanned_range: FileRange,
    /// Number of structural validator calls made
    pub validation_attempt_count: usize,
    /// Candidate input bytes reserved for structural parser work
    pub validation_input_bytes: usize,
    /// ZIP expanded bytes consumed across successful and failed validation attempts
    pub zip_work_bytes: usize,
    /// Candidates and input omitted by configured budgets
    pub omissions: EmbeddedDiscoveryOmissions,
}

/// Failure while allocating bounded discovery metadata
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EmbeddedDiscoveryError {
    /// A bounded metadata allocation could not be reserved
    AllocationFailure,
}

impl fmt::Display for EmbeddedDiscoveryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AllocationFailure => formatter.write_str("embedded discovery allocation failed"),
        }
    }
}

impl std::error::Error for EmbeddedDiscoveryError {}

#[derive(Debug)]
pub(in crate::artifact) enum EmbeddedDiscoveryMemoryError {
    Discovery(EmbeddedDiscoveryError),
    Memory(MemoryError),
}

impl fmt::Display for EmbeddedDiscoveryMemoryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Discovery(error) => error.fmt(formatter),
            Self::Memory(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for EmbeddedDiscoveryMemoryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Discovery(error) => Some(error),
            Self::Memory(error) => Some(error),
        }
    }
}

impl From<EmbeddedDiscoveryError> for EmbeddedDiscoveryMemoryError {
    fn from(error: EmbeddedDiscoveryError) -> Self {
        Self::Discovery(error)
    }
}

impl From<MemoryError> for EmbeddedDiscoveryMemoryError {
    fn from(error: MemoryError) -> Self {
        Self::Memory(error)
    }
}

pub(super) struct DiscoveryAdmission<'a> {
    pub(super) retained: &'a mut MemoryLease,
    pub(super) scratch: &'a mut MemoryLease,
}

#[derive(Clone, Copy)]
pub(super) struct MarkerCandidate {
    pub(super) format: EmbeddedFormat,
    pub(super) offset: usize,
}

#[derive(Clone, Copy)]
pub(super) struct ZipBoundary {
    pub(super) offset: usize,
    pub(super) end: usize,
}

pub(super) struct MarkerScan {
    pub(super) markers: Vec<MarkerCandidate>,
    pub(super) boundaries: Vec<ZipBoundary>,
    pub(super) last_omitted_boundary_offset: Option<usize>,
    pub(super) scan_length: usize,
    pub(super) omissions: EmbeddedDiscoveryOmissions,
}

pub(super) fn map_lease_error(error: LeaseAllocError) -> EmbeddedDiscoveryMemoryError {
    match error {
        LeaseAllocError::Memory(error) => EmbeddedDiscoveryMemoryError::Memory(error),
        LeaseAllocError::Overflow | LeaseAllocError::Allocation => {
            EmbeddedDiscoveryError::AllocationFailure.into()
        }
    }
}

pub(super) fn reserve_next<T>(
    values: &mut Vec<T>,
    maximum: usize,
    memory: Option<&mut MemoryLease>,
) -> Result<(), EmbeddedDiscoveryMemoryError> {
    lease::grow_vec_capped(values, maximum, memory).map_err(map_lease_error)
}

pub(super) fn reserve_vec<T>(
    values: &mut Vec<T>,
    required: usize,
    memory: Option<&mut MemoryLease>,
) -> Result<(), EmbeddedDiscoveryMemoryError> {
    lease::grow_vec_exact_opt(values, required, memory).map_err(map_lease_error)
}
