//! Public format limits, publication totals and borrowed read events

use crate::evidence::{Edge, Node, Source};
use std::io;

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

/// A decoded item in a normalized published graph, borrowed for one callback
#[non_exhaustive]
pub enum PublishedEvent<'a> {
    /// Beginning of a Case, before its ordered sections
    Header {
        /// One-based position in the selected Cases, including omitted ones
        ordinal: u64,
        /// Claimed identity, checked at the end of this Case
        case_id: &'a str,
        /// Raw JSON for the producer-defined scope
        scope: &'a str,
        /// Count of canonical one-based node IDs declared for this Case
        node_count: usize,
    },
    /// Validated source descriptor
    Source(&'a Source),
    /// Blob descriptor, without expanded payload data
    Blob {
        /// Content address
        id: &'a str,
        /// Decoded length in bytes
        byte_length: usize,
    },
    /// Expanded node, with the length of its referenced blob if any
    Node(&'a Node, Option<usize>),
    /// One logical edge, including those decoded from runs
    Edge(&'a Edge),
    /// Producer-reported limitation
    Limitation(&'a str),
    /// Case boundaries and canonical identity have been checked
    End,
}

pub(super) type Visitor<'a> = dyn FnMut(PublishedEvent<'_>) -> io::Result<()> + 'a;
