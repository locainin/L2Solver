//! Bounded JSON encoding and decoding for Case graphs

use super::{
    Blob, Case, CaseResourceLimits, Edge, EvidenceError, MAX_BLOBS, MAX_EDGES, MAX_LIMITATIONS,
    MAX_NODES, MAX_SOURCES, Node, Source,
};
use crate::{
    evidence::{bounded, preflight},
    serialization::CountWriter,
};
use serde::Deserialize;
use std::{
    collections::{HashMap, hash_map::RandomState},
    sync::Arc,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaseWire {
    schema_version: u32,
    collection_complete: bool,
    #[serde(default)]
    resource_limits: CaseResourceLimits,
    #[serde(deserialize_with = "bounded::deserialize_vec::<_, Source, MAX_SOURCES>")]
    sources: Vec<Source>,
    #[serde(deserialize_with = "bounded::deserialize_vec::<_, Blob, MAX_BLOBS>")]
    blobs: Vec<Blob>,
    #[serde(deserialize_with = "bounded::deserialize_vec::<_, Node, MAX_NODES>")]
    nodes: Vec<Node>,
    #[serde(deserialize_with = "bounded::deserialize_vec::<_, Edge, MAX_EDGES>")]
    edges: Vec<Edge>,
    #[serde(deserialize_with = "bounded::deserialize_vec::<_, String, MAX_LIMITATIONS>")]
    limitations: Vec<String>,
}

impl Case {
    /// Decode and validate a JSON evidence case already bounded by its reader
    ///
    /// # Errors
    /// Returns an error for invalid JSON or invalid evidence
    pub fn from_json(bytes: &[u8]) -> Result<Self, EvidenceError> {
        preflight::check_details(bytes)?;
        let wire: CaseWire =
            serde_json::from_slice(bytes).map_err(|_| EvidenceError::InvalidJson)?;
        let mut case = Self {
            schema_version: wire.schema_version,
            collection_complete: wire.collection_complete,
            resource_limits: wire.resource_limits,
            sources: wire.sources,
            blobs: wire.blobs,
            nodes: wire.nodes,
            edges: wire.edges,
            limitations: wire.limitations,
            blob_bytes: 0,
            details_bytes: 0,
            blob_index: HashMap::new(),
            edge_index: HashMap::new(),
            edge_links: Vec::new(),
            edge_hash: RandomState::new(),
            source_index: HashMap::new(),
            range_count: 0,
            identity: Arc::new(()),
            transaction_checkpoints: Vec::new(),
            memory: None,
        };
        case.rebuild_indexes()?;
        let (blob_bytes, details_bytes) = case.validate_inner(false)?;
        case.blob_bytes = blob_bytes;
        case.details_bytes = details_bytes;
        Ok(case)
    }

    /// Encode a validated case after a fallible exact-size reservation
    ///
    /// # Errors
    /// Returns an error for invalid case data, size overflow, or allocation failure
    pub fn to_json(&self) -> Result<Vec<u8>, EvidenceError> {
        self.validate()?;
        let mut counter = CountWriter::new(usize::MAX);
        serde_json::to_writer(&mut counter, self).map_err(|_| EvidenceError::InvalidJson)?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(counter.written()).map_err(|_| {
            EvidenceError::AllocationFailed {
                field: "encoded case JSON",
            }
        })?;
        self.write_validated_json(&mut bytes)?;
        Ok(bytes)
    }

    /// Stream one validated case to a JSON writer without allocating an encoded copy
    ///
    /// # Errors
    /// Returns an error for invalid case data, serialization failure, or output failure
    pub fn write_json(&self, output: &mut impl std::io::Write) -> Result<(), EvidenceError> {
        self.validate()?;
        self.write_validated_json(output)
    }

    fn write_validated_json(&self, output: &mut impl std::io::Write) -> Result<(), EvidenceError> {
        serde_json::to_writer(output, self).map_err(|error| {
            if error.is_io() {
                EvidenceError::WriteFailed
            } else {
                EvidenceError::InvalidJson
            }
        })
    }
}
