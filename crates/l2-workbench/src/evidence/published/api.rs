/// Current published evidence encoding shared with capture export
pub const PUBLISHED_EVIDENCE_ENCODING_VERSION: u32 = super::format::VERSION;

/// Bounds applied independently to the input stream, canonical output, and each normalized record
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublishedEvidenceLimits {
    pub(super) maximum_stream_bytes: u64,
    pub(super) maximum_record_bytes: usize,
}

impl PublishedEvidenceLimits {
    /// Set maximum stream bytes and the maximum length of one normalized JSONL record
    #[must_use]
    pub const fn new(maximum_stream_bytes: u64, maximum_record_bytes: usize) -> Self {
        Self {
            maximum_stream_bytes,
            maximum_record_bytes,
        }
    }
}

/// Case identity and byte counts from one normalized publication
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublishedCaseUsage {
    /// Identity derived from the canonical version-two record and selected ordinal
    pub case_id: String,
    /// Normalized JSONL length
    pub encoded_bytes: u64,
}
