//! Expansion limits, outcome types, and error classification

use crate::arguments::ExpandArgs;
use l2_workbench::{
    artifact::zip::has_zip_end_record,
    evidence::EvidenceError,
    job::{MemoryBudget, MemoryClass, MemoryError, MemoryLease},
};
use std::{error::Error, fmt};

const ZIP_LOCAL_MAGIC: &[u8; 4] = b"PK\x03\x04";
const ZIP_EMPTY_MAGIC: &[u8; 4] = b"PK\x05\x06";
const ZIP64_MAGIC: &[u8; 4] = b"PK\x06\x06";

pub(super) struct ChargedInput {
    pub(super) bytes: Vec<u8>,
    _memory: Option<MemoryLease>,
}

impl ChargedInput {
    pub(super) fn from_slice(
        memory: Option<&MemoryBudget>,
        bytes: &[u8],
    ) -> Result<Self, ExpansionError> {
        let requested = u64::try_from(bytes.len()).map_err(ExpansionError::invariant)?;
        let mut lease = memory
            .map(|budget| budget.try_reserve(MemoryClass::Executor, requested))
            .transpose()?;
        let mut retained = Vec::new();
        retained
            .try_reserve_exact(bytes.len())
            .map_err(ExpansionError::resource)?;
        if let Some(lease) = &mut lease {
            lease.try_resize(
                u64::try_from(retained.capacity()).map_err(ExpansionError::invariant)?,
            )?;
        }
        retained.extend_from_slice(bytes);
        Ok(Self {
            bytes: retained,
            _memory: lease,
        })
    }
}

pub(super) fn is_zip(bytes: &[u8]) -> bool {
    bytes.starts_with(ZIP_LOCAL_MAGIC)
        || bytes.starts_with(ZIP_EMPTY_MAGIC)
        || bytes.starts_with(ZIP64_MAGIC)
        || has_zip_end_record(bytes)
}

#[derive(Clone, Copy)]
pub(in crate::workbench::expand) struct WorkItem {
    pub(in crate::workbench::expand) node: u64,
    pub(in crate::workbench::expand) depth: usize,
    pub(in crate::workbench::expand) root: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench) struct ExpansionLimits {
    pub(in crate::workbench) depth: usize,
    pub(in crate::workbench) objects: usize,
    pub(in crate::workbench) input_bytes: usize,
    pub(in crate::workbench) archive_entries: usize,
    pub(in crate::workbench) member_bytes: usize,
    pub(in crate::workbench) zip_work_bytes: usize,
    pub(in crate::workbench) retained_bytes: usize,
}

impl From<&ExpandArgs> for ExpansionLimits {
    fn from(args: &ExpandArgs) -> Self {
        Self {
            depth: args.max_depth as usize,
            objects: args.max_objects.get(),
            input_bytes: args.max_input_bytes.get(),
            archive_entries: args.max_archive_entries.get(),
            member_bytes: args.max_member_bytes.get(),
            zip_work_bytes: args.max_zip_work_bytes.get(),
            retained_bytes: args.max_retained_bytes.get(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::workbench) enum CandidateMode {
    StrictSelected,
    SpeculativeProbe,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::workbench) struct CandidateRejection {
    pub(in crate::workbench) node: u64,
    pub(in crate::workbench) format: &'static str,
    pub(in crate::workbench) message: String,
}

#[derive(Debug, PartialEq, Eq)]
pub(in crate::workbench) struct ExpansionOutcome {
    pub(in crate::workbench) created_nodes: Vec<u64>,
    pub(in crate::workbench) complete: bool,
    pub(in crate::workbench) rejections: Vec<CandidateRejection>,
    pub(in crate::workbench) work_bytes: usize,
}

#[derive(Debug)]
pub(in crate::workbench) enum ExpansionError {
    Rejected(CandidateRejection),
    Failure(ExpansionFailure),
    Memory(MemoryError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::workbench) enum ExpansionFailureKind {
    Invariant,
    Io,
    Resource,
}

#[derive(Debug)]
pub(in crate::workbench) struct ExpansionFailure {
    pub(in crate::workbench) kind: ExpansionFailureKind,
    source: Box<dyn Error>,
}

impl ExpansionError {
    pub(in crate::workbench) fn invariant(error: impl Error + 'static) -> Self {
        Self::failure(ExpansionFailureKind::Invariant, Box::new(error))
    }

    pub(in crate::workbench) fn resource(error: impl Error + 'static) -> Self {
        Self::failure(ExpansionFailureKind::Resource, Box::new(error))
    }

    fn failure(kind: ExpansionFailureKind, source: Box<dyn Error>) -> Self {
        Self::Failure(ExpansionFailure { kind, source })
    }
}

impl fmt::Display for ExpansionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(rejection) => write!(
                formatter,
                "candidate node {} was rejected as {}: {}",
                rejection.node, rejection.format, rejection.message
            ),
            Self::Failure(failure) => {
                let category = match failure.kind {
                    ExpansionFailureKind::Invariant => "invariant",
                    ExpansionFailureKind::Io => "I/O",
                    ExpansionFailureKind::Resource => "resource",
                };
                write!(formatter, "{category} failure: {}", failure.source)
            }
            Self::Memory(error) => write!(formatter, "expansion memory admission failed: {error}"),
        }
    }
}

impl Error for ExpansionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Rejected(_) => None,
            Self::Failure(failure) => Some(failure.source.as_ref()),
            Self::Memory(error) => Some(error),
        }
    }
}

impl From<Box<dyn Error>> for ExpansionError {
    fn from(error: Box<dyn Error>) -> Self {
        if let Some(memory) = error.downcast_ref::<MemoryError>() {
            return Self::Memory(*memory);
        }
        if let Some(EvidenceError::Memory(memory)) = error.downcast_ref::<EvidenceError>() {
            return Self::Memory(*memory);
        }
        let kind = error.downcast_ref::<EvidenceError>().map_or_else(
            || {
                if error.downcast_ref::<std::io::Error>().is_some() {
                    ExpansionFailureKind::Io
                } else if error
                    .downcast_ref::<std::collections::TryReserveError>()
                    .is_some()
                {
                    ExpansionFailureKind::Resource
                } else {
                    ExpansionFailureKind::Invariant
                }
            },
            evidence_failure_kind,
        );
        Self::failure(kind, error)
    }
}

impl From<EvidenceError> for ExpansionError {
    fn from(error: EvidenceError) -> Self {
        if let EvidenceError::Memory(memory) = error {
            return Self::Memory(memory);
        }
        let kind = evidence_failure_kind(&error);
        Self::failure(kind, Box::new(error))
    }
}

impl From<MemoryError> for ExpansionError {
    fn from(error: MemoryError) -> Self {
        Self::Memory(error)
    }
}

impl From<std::io::Error> for ExpansionError {
    fn from(error: std::io::Error) -> Self {
        Self::failure(ExpansionFailureKind::Io, Box::new(error))
    }
}

impl From<&'static str> for ExpansionError {
    fn from(message: &'static str) -> Self {
        Self::failure(ExpansionFailureKind::Invariant, Box::from(message))
    }
}

const fn evidence_failure_kind(error: &EvidenceError) -> ExpansionFailureKind {
    match error {
        EvidenceError::WriteFailed => ExpansionFailureKind::Io,
        EvidenceError::CaseTooLarge { .. }
        | EvidenceError::QuotaExceeded { .. }
        | EvidenceError::NodeDetailsTooLarge { .. }
        | EvidenceError::TotalDetailsTooLarge { .. }
        | EvidenceError::AllocationFailed { .. } => ExpansionFailureKind::Resource,
        _ => ExpansionFailureKind::Invariant,
    }
}
