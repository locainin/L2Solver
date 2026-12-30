//! Artifact export limits, coverage counters, provenance records, and bounded encoder

use l2_workbench::{
    evidence::{Node, SourceRange},
    job::{MemoryBudget, MemoryClass, MemoryLease},
};
use serde::{Deserialize, Serialize};
use std::{
    error::Error,
    io::{self, Write},
};

// Unidentified standard input retains the aggregate sidecar bound
const MAXIMUM_ARTIFACTS: u64 = 16_384;
const MAXIMUM_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;
const MAXIMUM_PROVENANCE_ENTRIES: u64 = 65_536;
const MAXIMUM_PROVENANCE_BYTES: u64 = 128 * 1024 * 1024;
const MAXIMUM_EVIDENCE_BYTES: u64 = 512 * 1024 * 1024;

/// Explicit aggregate limits for one published export
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub(in crate::export) struct ArtifactLimits {
    pub(in crate::export) artifacts: u64,
    pub(in crate::export) artifact_bytes: u64,
    pub(in crate::export) provenance_entries: u64,
    pub(in crate::export) provenance_bytes: u64,
    pub(in crate::export) evidence_bytes: u64,
}

impl Default for ArtifactLimits {
    fn default() -> Self {
        Self {
            artifacts: MAXIMUM_ARTIFACTS,
            artifact_bytes: MAXIMUM_ARTIFACT_BYTES,
            provenance_entries: MAXIMUM_PROVENANCE_ENTRIES,
            provenance_bytes: MAXIMUM_PROVENANCE_BYTES,
            evidence_bytes: MAXIMUM_EVIDENCE_BYTES,
        }
    }
}

impl ArtifactLimits {
    pub(in crate::export) fn file_extraction() -> Self {
        Self {
            evidence_bytes: crate::export::evidence::STREAM_ALL_CASES,
            ..Self::default()
        }
    }
}

/// Aggregate counts for selected, retained, and explicitly omitted artifact references
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub(in crate::export) struct ArtifactCoverage {
    pub(in crate::export) references_selected: u64,
    pub(in crate::export) references_retained: u64,
    pub(in crate::export) references_omitted: u64,
    pub(in crate::export) omission_details_retained: u64,
    pub(in crate::export) omission_details_not_retained: u64,
    pub(in crate::export) omission_detail_bytes_retained: u64,
    pub(in crate::export) unidentified_omissions: u64,
    pub(in crate::export) unique_artifacts_retained: u64,
    pub(in crate::export) artifact_bytes_retained: u64,
    pub(in crate::export) provenance_bytes_retained: u64,
    pub(in crate::export) duplicate_byte_references_grouped: u64,
    pub(in crate::export) candidate_bytes_omitted: u64,
    pub(in crate::export) count_limit_omissions: u64,
    pub(in crate::export) artifact_byte_limit_omissions: u64,
    pub(in crate::export) provenance_count_limit_omissions: u64,
    pub(in crate::export) provenance_byte_limit_omissions: u64,
    pub(in crate::export) unreadable_object_omissions: u64,
    pub(in crate::export) same_origin_references_suppressed: u64,
    pub(in crate::export) native_http_body_references_retained: u64,
    pub(in crate::export) native_ftp_candidate_references_retained: u64,
    pub(in crate::export) recovered_artifact_references_retained: u64,
    pub(in crate::export) tshark_object_references_retained: u64,
}

/// Source context retained for one artifact reference
#[derive(Deserialize, Serialize)]
pub(in crate::export) struct ArtifactProvenance {
    pub(in crate::export) category: String,
    pub(in crate::export) case_id: Option<String>,
    pub(in crate::export) selected_node_id: Option<u64>,
    pub(in crate::export) validation_node_id: Option<u64>,
    pub(in crate::export) extension_node_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::export) flow: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::export) supporting_flows: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::export) cohort_scope: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::export) node: Option<Node>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::export) description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::export) selection: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::export) signature_candidates: Vec<Node>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::export) source_ranges: Vec<SourceRange>,
    #[serde(skip)]
    pub(in crate::export) canonical_origin: serde_json::Value,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::export) enum AddOutcome {
    Stored,
    Duplicate,
    SameOrigin,
    Omitted(OmissionReason),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::export) enum OmissionReason {
    ArtifactCount,
    ArtifactBytes,
    ProvenanceCount,
    ProvenanceBytes,
    UnreadableObject,
}

impl OmissionReason {
    pub(super) const fn manifest_name(self) -> &'static str {
        match self {
            Self::ArtifactCount => "artifact_count_limit",
            Self::ArtifactBytes => "artifact_byte_limit",
            Self::ProvenanceCount => "provenance_count_limit",
            Self::ProvenanceBytes => "provenance_byte_limit",
            Self::UnreadableObject => "unreadable_object",
        }
    }
}

#[derive(Deserialize, Serialize)]
pub(super) struct IndexedArtifact {
    pub(super) entry_id: u64,
    pub(super) file_name: String,
    pub(super) bucket_name: String,
    pub(super) byte_length: u64,
}

#[derive(Deserialize)]
pub(super) struct StoredProvenanceOrigin<'a> {
    #[serde(borrow)]
    pub(super) canonical_origin: &'a serde_json::value::RawValue,
}

#[derive(Deserialize)]
pub(super) struct StoredProvenanceRaw<'a> {
    #[serde(borrow)]
    pub(super) provenance: &'a serde_json::value::RawValue,
}

#[derive(Deserialize)]
pub(super) struct StoredProvenanceOnly {
    pub(super) provenance: ArtifactProvenance,
}

#[derive(Serialize)]
pub(super) struct StoredProvenanceRecordRef<'a> {
    pub(super) canonical_origin: &'a serde_json::value::RawValue,
    pub(super) provenance: &'a ArtifactProvenance,
}

#[derive(Serialize)]
pub(super) struct OmittedArtifactDetailRef<'a> {
    pub(super) reason: &'static str,
    pub(super) bytes: u64,
    pub(super) category: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) case_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) selected_node_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) validation_node_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) extension_node_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) archive_parent_node_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) archive_path: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) selected_file_name: Option<&'a str>,
}

pub(super) struct BoundedBuffer {
    pub(super) bytes: Vec<u8>,
    maximum: usize,
    pub(super) failure: Option<Box<dyn Error>>,
    // The encoded bytes drop before their shared charge
    memory: Option<MemoryLease>,
}

impl BoundedBuffer {
    pub(super) fn new(
        maximum: usize,
        budget: Option<&MemoryBudget>,
    ) -> Result<Self, Box<dyn Error>> {
        Ok(Self {
            bytes: Vec::new(),
            maximum,
            failure: None,
            memory: budget
                .map(|budget| budget.try_reserve(MemoryClass::Publication, 0))
                .transpose()?,
        })
    }

    pub(super) fn encode<T: Serialize + ?Sized>(
        &mut self,
        value: &T,
    ) -> Result<(), Box<dyn Error>> {
        if let Err(error) = serde_json::to_writer(&mut *self, value) {
            return Err(self.failure.take().unwrap_or_else(|| Box::new(error)));
        }
        Ok(())
    }
}

impl Write for BoundedBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let Some(new_length) = self.bytes.len().checked_add(bytes.len()) else {
            return Err(io::Error::other("omission detail size overflow"));
        };
        if new_length > self.maximum {
            return Err(io::Error::other("omission detail exceeds its byte limit"));
        }
        if let Err(error) = crate::retained_memory::grow_vec_optional(
            &mut self.bytes,
            &mut self.memory,
            bytes.len(),
        ) {
            self.failure = Some(error);
            return Err(io::Error::other("publication buffer admission failed"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
