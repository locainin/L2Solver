use crate::evidence::SourceRange;
use serde::{Deserialize, Serialize};

/// Result state for exact syscall-to-capture byte correlation
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceMatchStatus {
    /// One unique flow and byte location had complete packet provenance
    ExactUniqueMatch,
    /// More than one matching location or an ambiguous flow generation remains
    Ambiguous,
    /// The syscall trace did not record a complete byte string
    IncompleteTraceBytes,
    /// The syscall transferred no bytes
    NoTransferredBytes,
    /// The syscall had no parsed socket tuple
    FlowUnavailable,
    /// No captured flow matched the exact endpoint tuple and direction
    NoMatchingFlow,
    /// A matching flow was present but its retained bytes did not match
    BytesNotObserved,
    /// Captured bytes matched but packet source ranges could not be resolved
    CaptureProvenanceUnavailable,
    /// The capture report omitted input that could contain another match
    CaptureIncomplete,
}

/// Exact packet byte range supporting one trace correlation
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TracePacketRange {
    /// Content-derived identity of the source capture file
    pub source: String,
    /// One-based packet number in the source capture
    pub packet: u64,
    /// Byte offset in the original capture source file
    pub offset: u64,
    /// Number of source bytes supporting the matched trace bytes
    pub length: u64,
}

/// One trace syscall's exact-match result and captured source ranges
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TraceCorrelation {
    /// Range of the syscall line in the externally collected trace file
    pub trace_source_range: SourceRange,
    /// Result state derived from the available trace evidence
    pub status: TraceMatchStatus,
    /// Count of exact byte locations found
    pub candidate_count: u64,
    /// Packet ranges supporting one exact candidate; ambiguity is stated separately
    pub captured_ranges: Vec<TracePacketRange>,
    /// Human-readable evidence boundary for this result
    pub explanation: String,
}
