use crate::endpoint::common::EndpointImportError;
use serde::Serialize;
use std::{fmt, io};

/// Four FILETIME values read from one NTFS timestamp attribute
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MftTimestampSet {
    /// Creation time in raw 100-nanosecond ticks since 1601-01-01 UTC
    pub creation: u64,
    /// Last data modification time in raw FILETIME ticks
    pub modified: u64,
    /// Last MFT record change time in raw FILETIME ticks
    pub record_changed: u64,
    /// Last access time in raw FILETIME ticks
    pub accessed: u64,
}

/// One filename attribute with its independent timestamps and exact raw range
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MftFileName {
    /// Parent file reference number from `$FILE_NAME`
    pub parent_file_reference: u64,
    /// Exact decoded NTFS filename component
    pub name: String,
    /// Namespace value stored in `$FILE_NAME`
    pub namespace: u8,
    /// Four FILETIME values stored in `$FILE_NAME`
    pub timestamps: MftTimestampSet,
    /// Full attribute range in the source MFT bytes
    pub source_range: crate::evidence::SourceRange,
}

/// One validated MFT file record with timestamps from its separate attributes
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MftRecord {
    /// Record number retained in the FILE record header
    pub record_number: u32,
    /// Sequence-qualified file reference used by NTFS directory entries
    pub file_reference: u64,
    /// Base record reference for an extension record, or zero
    pub base_file_reference: u64,
    /// FILE record flags retained without behavioral interpretation
    pub flags: u16,
    /// `$STANDARD_INFORMATION` timestamps, when present in this record
    pub standard_information: Option<MftTimestampSet>,
    /// Every resident `$FILE_NAME` attribute retained in source order
    pub file_names: Vec<MftFileName>,
    /// Any timestamp value that differs from a filename attribute
    pub timestamps_differ_from_file_name: bool,
    /// Exact FILE record range in the original MFT byte stream
    pub source_range: crate::evidence::SourceRange,
    /// Exact `$STANDARD_INFORMATION` attribute range, when present
    pub standard_information_range: Option<crate::evidence::SourceRange>,
}

/// Bounded MFT parse with source identity and explicit output omissions
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MftReport {
    /// SHA-256 identity of the exact MFT input bytes
    pub source_sha256: String,
    /// Exact input size in bytes
    pub source_length: u64,
    /// Record size read from the first FILE record
    pub record_size: u32,
    /// Valid FILE records encountered, including records omitted from output
    pub records_seen: u64,
    /// All-zero record slots encountered
    pub empty_slots: u64,
    /// Valid records omitted after the retained-record or source-byte limits
    pub omitted_records: u64,
    /// Valid records sent to a visitor instead of retained in `records`
    pub streamed_records: u64,
    /// Records retained with exact source ranges
    pub records: Vec<MftRecord>,
    /// Records whose `$STANDARD_INFORMATION` values differ from a filename attribute
    pub timestamp_differences: u64,
    /// Records beyond the bounded file-reference uniqueness check
    pub reference_checks_omitted: u64,
    /// False when details or identity checks were omitted
    pub complete: bool,
    /// Limits on what these records establish
    pub limitations: Vec<String>,
}

/// Failure while parsing an MFT source or writing one streamed record
#[derive(Debug)]
pub enum MftVisitError {
    /// The input did not satisfy native MFT structure or I/O rules
    Source(EndpointImportError),
    /// The source changed after its digest was calculated
    SourceChanged,
    /// The caller could not accept the next streamed record
    Visitor(io::Error),
}

impl fmt::Display for MftVisitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Source(source_error) => source_error.fmt(formatter),
            Self::SourceChanged => formatter.write_str("MFT source changed during parsing"),
            Self::Visitor(visitor_error) => visitor_error.fmt(formatter),
        }
    }
}

impl From<EndpointImportError> for MftVisitError {
    fn from(source: EndpointImportError) -> Self {
        Self::Source(source)
    }
}

impl std::error::Error for MftVisitError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Source(source_error) => Some(source_error),
            Self::SourceChanged => None,
            Self::Visitor(visitor_error) => Some(visitor_error),
        }
    }
}

pub(super) fn empty_report(record_size: u32) -> MftReport {
    MftReport {
        source_sha256: String::new(),
        source_length: 0,
        record_size,
        records_seen: 0,
        empty_slots: 0,
        omitted_records: 0,
        streamed_records: 0,
        records: Vec::new(),
        timestamp_differences: 0,
        reference_checks_omitted: 0,
        complete: true,
        limitations: vec![
            "Different NTFS timestamp copies are independent file-state observations; they do not prove a deliberate timestamp change".to_owned(),
            "Buffered record details use bounded count and source-byte limits; omitted records are counted".to_owned(),
            "File-reference uniqueness is checked only for the first bounded set of records".to_owned(),
            "The raw MFT bytes and their acquisition history are not authenticated by this parser".to_owned(),
        ],
    }
}
