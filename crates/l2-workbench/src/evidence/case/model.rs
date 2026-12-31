//! Core Case data structures, limits, constructors, and read-only accessors

use super::{
    Blob, EdgeLinks, EdgeRows, EvidenceError, Node, RetainedEdge, Source, memory, transaction,
};
use crate::job::MemoryBudget;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, hash_map::RandomState},
    sync::{Arc, Mutex},
};

/// Current serialized evidence schema version
pub const SCHEMA_VERSION: u32 = 1;
/// Maximum number of distinct source content hashes
pub const MAX_SOURCES: usize = 256;
/// Maximum bytes in a source basename, measured as UTF-8
pub const MAX_SOURCE_LABEL_BYTES: usize = 256;
/// Maximum alternate basenames retained for one source hash
pub const MAX_SOURCE_ALIASES: usize = 256;
/// Legacy default used by commands that require an explicit per-operation byte budget
///
/// Cases have no aggregate blob ceiling unless `Case::with_blob_limit` selects one
pub const MAX_BLOB_TOTAL_BYTES: usize = 16 * 1024 * 1024;
/// Maximum distinct blobs before evidence references are considered
pub const MAX_BLOBS: usize = MAX_NODES + MAX_SOURCES;
/// Maximum number of observation and derivation nodes
pub const MAX_NODES: usize = 65_536;
/// Maximum number of edge storage slots and legacy scalar edges
pub const MAX_EDGES: usize = 131_072;
/// Maximum encoded JSON details for one node
pub const MAX_NODE_DETAILS_BYTES: usize = 4 * 1024;
/// Maximum UTF-8 bytes in a retained evidence-node kind
pub const MAX_NODE_KIND_BYTES: usize = 64;
/// Maximum aggregate encoded node details in legacy Cases and stream snapshots
pub const MAX_TOTAL_DETAILS_BYTES: usize = 16 * 1024 * 1024;
/// Maximum source ranges retained by one ordinary observation node
///
/// A dechunked body with a separate range receipt uses the case-wide bound
pub const MAX_NODE_RANGES: usize = crate::tcp_range::MAX_OBSERVATIONS;
/// Maximum source ranges retained by one case
pub const MAX_TOTAL_SOURCE_RANGES: usize = 131_072;
/// Maximum bytes in a relationship name
pub const MAX_RELATION_BYTES: usize = 64;
/// Maximum bytes in a relationship reason
pub const MAX_REASON_BYTES: usize = 512;
/// Maximum limitation statements in one case
pub const MAX_LIMITATIONS: usize = 128;
/// Maximum bytes in one limitation statement
pub const MAX_LIMITATION_BYTES: usize = 1024;
/// Maximum encoded JSON document accepted or emitted by the case model
///
/// This is a default stream and journal budget, not a case-validity ceiling
pub const MAX_CASE_JSON_BYTES: usize = 64 * 1024 * 1024;

/// Caller-selected aggregate retention policy stored with a case
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseResourceLimits {
    /// Optional maximum distinct blob bytes retained by this case
    pub blob_bytes: Option<usize>,
}

impl CaseResourceLimits {
    pub(super) const fn is_unlimited(&self) -> bool {
        self.blob_bytes.is_none()
    }
}

/// Exact retained evidence totals returned from the Case's validated counters
///
/// These values match the retained records after successful Case mutations.
/// `Case::validate` independently recomputes the totals and rejects inconsistent counters
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CaseResourceUsage {
    /// Bytes in distinct retained blobs, including their external report payloads
    pub blob_bytes: usize,
    /// Compact JSON encoded byte length of all retained node details
    pub details_bytes: usize,
    /// Number of source ranges retained across all nodes
    pub source_ranges: usize,
}

/// A validated, content-addressed evidence graph with bounded retained data
#[derive(Debug)]
pub struct Case {
    pub(in crate::evidence) schema_version: u32,
    pub(in crate::evidence) collection_complete: bool,
    pub(in crate::evidence) resource_limits: CaseResourceLimits,
    pub(in crate::evidence) sources: Vec<Source>,
    pub(in crate::evidence) blobs: Vec<Blob>,
    pub(in crate::evidence) nodes: Vec<Node>,
    pub(in crate::evidence) edges: EdgeRows,
    pub(in crate::evidence) limitations: Vec<String>,
    pub(in crate::evidence) blob_bytes: usize,
    pub(in crate::evidence) payloads: super::payloads::Payloads,
    // Original JSON length less the resident blob length across distinct packed reports
    pub(in crate::evidence) receipt_savings: usize,
    pub(in crate::evidence) details_bytes: usize,
    pub(super) blob_index: HashMap<String, usize>,
    pub(super) edge_index: HashMap<EdgeIndexKey, u32>,
    pub(super) edge_links: Vec<EdgeLinks>,
    pub(super) edge_hash: RandomState,
    pub(super) source_index: HashMap<String, usize>,
    pub(super) range_count: usize,
    // A stable token lets recovery work stay tied to this exact graph
    pub(super) identity: Arc<()>,
    pub(super) transaction_checkpoints: Vec<transaction::CaseCheckpoint>,
    pub(super) memory: Option<memory::CaseMemory>,
    // Lazily allocated deflate encoder + scratch buffer reused across receipt writes on this Case
    pub(in crate::evidence) receipt_scratch:
        Mutex<Option<Box<crate::evidence::published::receipts::CompressScratch>>>,
    // Once any receipt in this Case is packed, keep packing all subsequent receipts
    pub(in crate::evidence) packed_any_receipt: bool,
}

impl PartialEq for Case {
    fn eq(&self, other: &Self) -> bool {
        self.schema_version == other.schema_version
            && self.collection_complete == other.collection_complete
            && self.resource_limits == other.resource_limits
            && self.sources == other.sources
            && self.blobs == other.blobs
            && self.nodes == other.nodes
            && self.edge_count() == other.edge_count()
            && (std::ptr::eq(self, other)
                || self
                    .edge_pages(0, None)
                    .zip(other.edge_pages(0, None))
                    .all(|pair| matches!(pair, (Ok(a), Ok(b)) if a == b)))
            && self.limitations == other.limitations
            && self.blob_bytes == other.blob_bytes
            && self.payloads.rows == other.payloads.rows
            && self.receipt_savings == other.receipt_savings
            && self.details_bytes == other.details_bytes
            && self.blob_index == other.blob_index
            && self.source_index == other.source_index
            && self.range_count == other.range_count
    }
}

impl Eq for Case {}

impl Default for Case {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct EdgeIndexKey(pub(super) u32);

/// Opaque identity token for one exact retained Case instance
#[derive(Clone, Debug)]
pub struct CaseIdentity(Arc<()>);

impl CaseIdentity {
    /// Return whether this token identifies the supplied Case instance
    #[must_use]
    pub fn identifies(&self, case: &Case) -> bool {
        Arc::ptr_eq(&self.0, &case.identity)
    }
}

impl Case {
    /// The largest mutable graph admitted by the 64-bit extraction plan
    ///
    /// This bounds the number of active identities. It never reserves their
    /// storage up front, and does not limit the streaming graph reader
    pub const MAX_PAGED_NODES: usize = 1 << 20;
    /// Every distinct blob must be referenced by a node or source
    pub const MAX_PAGED_BLOBS: usize = Self::MAX_PAGED_NODES + MAX_SOURCES;
    /// Upper bound on all source mappings in a mutable paged graph
    pub const MAX_PAGED_RANGES: usize = 10_000_000;
    /// Combined upper bound under the per-node detail limit
    pub const MAX_PAGED_DETAILS_BYTES: usize =
        Self::MAX_PAGED_NODES.saturating_mul(MAX_NODE_DETAILS_BYTES);

    // The caller opts into disk storage. Persisted fields cannot raise limits
    pub(in crate::evidence) const fn is_paged(&self) -> bool {
        cfg!(target_pointer_width = "64")
            && matches!(self.edges.policy, super::edges::RelationshipPolicy::Paged)
    }

    /// Number of node identities accepted under the current storage policy
    #[must_use]
    pub const fn node_limit(&self) -> usize {
        if self.is_paged() {
            Self::MAX_PAGED_NODES
        } else {
            MAX_NODES
        }
    }

    /// The largest number of distinct blobs the nodes and sources can reference
    #[must_use]
    pub const fn blob_count_limit(&self) -> usize {
        if self.is_paged() {
            Self::MAX_PAGED_BLOBS
        } else {
            MAX_BLOBS
        }
    }

    /// Aggregate range limit, independent of the per-node mapping limit
    #[must_use]
    pub const fn source_range_limit(&self) -> usize {
        if self.is_paged() {
            Self::MAX_PAGED_RANGES
        } else {
            MAX_TOTAL_SOURCE_RANGES
        }
    }

    /// Aggregate detail bytes admissible under the active storage policy
    #[must_use]
    pub const fn details_limit(&self) -> usize {
        // On paged workspaces only the per-node bound and actual memory admission
        // constrain detail growth. The product is an upper bound, never a reservation
        if self.is_paged() {
            Self::MAX_PAGED_DETAILS_BYTES
        } else {
            MAX_TOTAL_DETAILS_BYTES
        }
    }

    /// Create an empty case using the current schema
    #[must_use]
    pub fn new() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            collection_complete: true,
            resource_limits: CaseResourceLimits::default(),
            sources: Vec::new(),
            blobs: Vec::new(),
            nodes: Vec::new(),
            edges: EdgeRows::default(),
            limitations: Vec::new(),
            blob_bytes: 0,
            payloads: super::payloads::Payloads::default(),
            receipt_savings: 0,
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
            receipt_scratch: Mutex::new(None),
            packed_any_receipt: false,
        }
    }

    /// Create an empty Case that charges retained blobs and logical graph storage
    ///
    /// # Errors
    /// Returns an error if the shared budget cannot create a Case lease
    pub fn with_memory_budget(budget: &MemoryBudget) -> Result<Self, EvidenceError> {
        let mut case = Self::new();
        case.memory = Some(memory::CaseMemory::new(budget)?);
        Ok(case)
    }

    /// Create an empty case with an explicit aggregate blob-retention budget
    ///
    /// The limit is an analyst-selected policy and is persisted in case JSON
    ///
    /// # Errors
    /// Returns an error when the supplied byte budget is zero
    pub fn with_blob_limit(maximum: usize) -> Result<Self, EvidenceError> {
        if maximum == 0 {
            return Err(EvidenceError::InvalidResourceLimit {
                field: "blob bytes",
            });
        }
        let mut case = Self::new();
        case.resource_limits.blob_bytes = Some(maximum);
        Ok(case)
    }

    /// Create a Case with both a blob-retention policy and shared live-memory admission
    ///
    /// # Errors
    /// Returns an error for a zero blob limit or a failed shared-memory lease
    pub fn with_blob_limit_and_memory_budget(
        maximum: usize,
        budget: &MemoryBudget,
    ) -> Result<Self, EvidenceError> {
        let mut case = Self::with_blob_limit(maximum)?;
        case.memory = Some(memory::CaseMemory::new(budget)?);
        Ok(case)
    }

    /// Make an independent Case copy, reserving a separate charge when memory admission is active
    ///
    /// # Errors
    /// Returns an error if copying fails verification, storage or shared memory admission
    pub fn try_clone(&self) -> Result<Self, EvidenceError> {
        // A cloned graph can diverge and must have its own live charge
        let memory = self
            .memory
            .as_ref()
            .map(memory::CaseMemory::try_duplicate)
            .transpose()?;
        let mut copy = Self {
            schema_version: self.schema_version,
            collection_complete: self.collection_complete,
            resource_limits: self.resource_limits,
            sources: self.sources.clone(),
            blobs: self.blobs.clone(),
            nodes: self.nodes.clone(),
            edges: self.edges.try_clone()?,
            limitations: self.limitations.clone(),
            blob_bytes: self.blob_bytes,
            payloads: self.copy_payloads()?,
            receipt_savings: self.receipt_savings,
            details_bytes: self.details_bytes,
            blob_index: self.blob_index.clone(),
            edge_index: self.edge_index.clone(),
            edge_links: self.edge_links.clone(),
            edge_hash: self.edge_hash.clone(),
            source_index: self.source_index.clone(),
            range_count: self.range_count,
            identity: Arc::new(()),
            transaction_checkpoints: Vec::new(),
            memory,
            receipt_scratch: Mutex::new(None),
            packed_any_receipt: self.packed_any_receipt,
        };
        let graph_bytes = copy
            .memory
            .as_ref()
            .map(|_| memory::graph_bytes(&copy))
            .transpose()?;
        if let Some(memory) = &mut copy.memory {
            let bytes = copy
                .blobs
                .iter()
                .try_fold(0_u64, |total, blob| {
                    u64::try_from(blob.bytes.capacity())
                        .ok()
                        .and_then(|value| total.checked_add(value))
                })
                .ok_or(EvidenceError::ArithmeticOverflow {
                    field: "Case memory bytes",
                })?;
            memory
                .blobs
                .try_resize(bytes)
                .map_err(EvidenceError::Memory)?;
            if let Some(graph_bytes) = graph_bytes {
                memory.set_graph(graph_bytes)?;
            }
        }
        Ok(copy)
    }

    pub(in crate::evidence) fn memory_limit_bytes(&self) -> Option<u64> {
        self.memory
            .as_ref()
            .map(memory::CaseMemory::budget_limit_bytes)
    }

    /// Return the optional caller-selected aggregate blob-retention budget
    #[must_use]
    pub const fn blob_byte_limit(&self) -> Option<usize> {
        self.resource_limits.blob_bytes
    }

    /// Return this Case's current retained allocation charge, when admission is enabled
    ///
    /// This excludes scratch allocations, other Cases, allocator overhead, and process RSS
    #[must_use]
    pub fn charged_memory_bytes(&self) -> Option<u64> {
        self.memory
            .as_ref()
            .map(|memory| memory.graph_bytes() + memory.blobs.bytes())
    }

    /// Return a read-only snapshot of retained blob, node-detail, and source-range usage
    ///
    /// This reads the counters maintained by successful Case mutations in constant time.
    /// It does not scan records or serialize node details. `Case::validate` recomputes and
    /// checks these totals against the retained records
    #[must_use]
    pub const fn resource_usage(&self) -> CaseResourceUsage {
        CaseResourceUsage {
            blob_bytes: self.blob_bytes.saturating_add(self.payloads.bytes()),
            details_bytes: self.details_bytes,
            source_ranges: self.range_count,
        }
    }

    /// Return the case schema version
    #[must_use]
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Return whether all collection and retention work recorded in this case completed
    #[must_use]
    pub const fn collection_complete(&self) -> bool {
        self.collection_complete
    }

    /// Return source identities in their stable insertion order
    #[must_use]
    pub fn sources(&self) -> &[Source] {
        &self.sources
    }

    /// Return deduplicated retained blobs
    #[must_use]
    pub fn blobs(&self) -> &[Blob] {
        &self.blobs
    }

    /// Return observation nodes in their canonical identifier order
    #[must_use]
    pub fn nodes(&self) -> &[Node] {
        &self.nodes
    }

    /// Materialize all relationships in insertion order, borrowing a resident slice when possible
    ///
    /// Prefer [`Case::edge_pages`] for bounded reads of large Cases
    ///
    /// # Errors
    /// Returns an error if the relationship store cannot be read or the allocation fails
    pub fn edges(&self) -> Result<std::borrow::Cow<'_, [RetainedEdge]>, EvidenceError> {
        self.edges.read(0..self.edge_count())
    }

    /// Stop at the first matching relationship, loading at most one page at a time
    ///
    /// # Errors
    /// Returns an error if the relationship store cannot be read
    pub fn any_edge(
        &self,
        mut matches: impl FnMut(&RetainedEdge) -> bool,
    ) -> Result<bool, EvidenceError> {
        for page in self.edge_pages(0, None) {
            if page
                .map_err(|_| EvidenceError::RelationshipStorage)?
                .iter()
                .any(&mut matches)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Return an opaque token used to bind retained work to this exact case instance
    #[must_use]
    pub fn identity(&self) -> CaseIdentity {
        CaseIdentity(Arc::clone(&self.identity))
    }

    /// Return case-level scope and interpretation limits
    #[must_use]
    pub fn limitations(&self) -> &[String] {
        &self.limitations
    }
}
