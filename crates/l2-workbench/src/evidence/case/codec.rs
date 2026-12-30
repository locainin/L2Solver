//! Bounded JSON encoding and decoding for Case graphs

use super::{
    Blob, Case, CaseResourceLimits, Edge, EdgeRows, EvidenceError, MAX_BLOBS, MAX_EDGES,
    MAX_LIMITATIONS, MAX_LOGICAL_EDGES, MAX_NODES, MAX_SOURCES, MAX_TOTAL_DETAILS_BYTES,
    MAX_TOTAL_SOURCE_RANGES, Node, Source,
};
use crate::{
    evidence::{bounded, preflight},
    serialization::CountWriter,
};
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{Error as _, SeqAccess, Visitor},
};
use serde_json::value::RawValue;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaseWire<'a> {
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
    #[serde(borrow)]
    edges: &'a RawValue,
    #[serde(deserialize_with = "bounded::deserialize_vec::<_, String, MAX_LIMITATIONS>")]
    limitations: Vec<String>,
}

impl Case {
    /// Whether the retained records or external payloads require a SQLite checkpoint
    #[must_use]
    pub fn requires_disk_graph(&self) -> bool {
        self.require_legacy().is_err()
    }

    // Check the retained graph, independent of which policy admitted it.
    // Small workspace Cases keep their exact legacy encoding and checkpoint hash
    pub(super) fn require_legacy(&self) -> Result<(), EvidenceError> {
        self.edges.require_legacy()?;
        if !self.payloads.rows.is_empty() {
            return Err(EvidenceError::ReceiptStorage);
        }
        for (count, maximum, field) in [
            (self.nodes.len(), MAX_NODES, "nodes"),
            (self.blobs.len(), MAX_BLOBS, "blobs"),
            (self.range_count, MAX_TOTAL_SOURCE_RANGES, "source ranges"),
        ] {
            if count > maximum {
                return Err(EvidenceError::QuotaExceeded { field, maximum });
            }
        }
        if self.details_bytes > MAX_TOTAL_DETAILS_BYTES {
            return Err(EvidenceError::TotalDetailsTooLarge {
                length: self.details_bytes,
                maximum: MAX_TOTAL_DETAILS_BYTES,
            });
        }
        Ok(())
    }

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
            limitations: wire.limitations,
            ..Self::new()
        };
        case.rebuild_indexes()?;
        decode_edges(wire.edges, &mut case)?;
        let (blob_bytes, details_bytes) = case.validate_inner(false)?;
        case.blob_bytes = blob_bytes;
        case.restore_receipt_savings()?;
        case.details_bytes = details_bytes;
        Ok(case)
    }

    /// Encode a validated case after a fallible exact-size reservation
    ///
    /// # Errors
    /// Returns an error for invalid case data, size overflow, or allocation failure
    pub fn to_json(&self) -> Result<Vec<u8>, EvidenceError> {
        self.require_legacy()?;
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
        self.require_legacy()?;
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

impl Serialize for Case {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{Error as _, SerializeStruct};
        #[derive(Serialize)]
        struct Grouped<'a> {
            grouped: EdgePrefix<'a>,
        }

        // Direct Serde callers also need the entire preflight before any output.
        // Existing recovery checkpoints depend on this field order
        self.require_legacy().map_err(S::Error::custom)?;
        let limited = !self.resource_limits.is_unlimited();
        let mut wire = serializer.serialize_struct("Case", 7 + usize::from(limited))?;
        wire.serialize_field("schema_version", &self.schema_version)?;
        wire.serialize_field("collection_complete", &self.collection_complete)?;
        if limited {
            wire.serialize_field("resource_limits", &self.resource_limits)?;
        }
        wire.serialize_field("sources", &self.sources)?;
        wire.serialize_field("blobs", &self.blobs)?;
        wire.serialize_field("nodes", &self.nodes)?;
        let rows = EdgePrefix(&self.edges, self.edge_count());
        if self.edge_count() <= MAX_EDGES {
            wire.serialize_field("edges", &rows)?;
        } else {
            // Dense arrays have an explicit envelope so old readers fail closed
            wire.serialize_field("edges", &Grouped { grouped: rows })?;
        }
        wire.serialize_field("limitations", &self.limitations)?;
        wire.end()
    }
}

// Stream exactly the selected canonical prefix for Case JSON and checkpoint hashes
pub(super) struct EdgePrefix<'a>(pub(super) &'a EdgeRows, pub(super) usize);

impl Serialize for EdgePrefix<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{Error as _, SerializeSeq};
        let mut sequence = serializer.serialize_seq(Some(self.1))?;
        for page in crate::evidence::EdgePages::prefix(self.0, self.1) {
            for edge in page.map_err(S::Error::custom)?.iter() {
                sequence.serialize_element(edge)?;
            }
        }
        sequence.end()
    }
}

fn decode_edges(raw: &RawValue, case: &mut Case) -> Result<(), EvidenceError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Grouped<'a> {
        #[serde(borrow)]
        grouped: &'a RawValue,
    }
    let (array, limit) = if raw.get().starts_with('{') {
        let envelope: Grouped =
            serde_json::from_str(raw.get()).map_err(|_| EvidenceError::InvalidJson)?;
        (envelope.grouped, MAX_LOGICAL_EDGES)
    } else {
        (raw, MAX_EDGES)
    };
    serde_json::Deserializer::from_str(array.get())
        .deserialize_seq(EdgeReader { case, limit })
        .map_err(|_| EvidenceError::InvalidJson)
}

struct EdgeReader<'a> {
    case: &'a mut Case,
    limit: usize,
}

impl<'de> Visitor<'de> for EdgeReader<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a bounded edge array")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<(), A::Error> {
        // Decode one link at a time so repeated text never forms a second expanded graph
        while let Some(edge) = sequence.next_element::<Edge>()? {
            if self.case.edges.len() == self.limit {
                return Err(A::Error::custom("edge array exceeds its limit"));
            }
            self.case.add_edge(edge).map_err(A::Error::custom)?;
        }
        Ok(())
    }
}
