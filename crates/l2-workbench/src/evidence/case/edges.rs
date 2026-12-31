//! Ordered relationship groups with independent exact and relation lookup chains

mod spill;

pub(in crate::evidence) use spill::{EdgeRows, SPILL_AT};

use super::{
    Case, Edge, EdgeIndexKey, EvidenceError, EvidenceStatus, MAX_EDGES, MAX_REASON_BYTES,
    MAX_RELATION_BYTES, memory, validate_text,
};
use serde::{Serialize, Serializer, ser::SerializeStruct};
use std::{collections::hash_map::RandomState, hash::BuildHasher, ops::Deref, sync::Arc};

// Bound the amplification of one retained description, including arbitrary target orders
const GROUP_SIZE: u8 = 16;
// Descriptions and index positions occupy separate allocations. A short
// group can use positions left free by scalar edges without reserving text twice
const LINKS_PER_SLOT: usize = 8;
/// Maximum number of logical links decoded from a legacy grouped Case
pub const MAX_LOGICAL_EDGES: usize = MAX_EDGES * LINKS_PER_SLOT;
/// Maximum number of logical relationships in a paged recovery Case
pub const MAX_PAGED_EDGES: usize = 10_000_000;

/// The caller chooses this policy. No serialized evidence field may enable it
#[derive(Clone, Copy, Debug, Default)]
pub(super) enum RelationshipPolicy {
    #[default]
    Legacy,
    Paged,
}

impl RelationshipPolicy {
    const fn slots(self) -> usize {
        match self {
            Self::Legacy => MAX_EDGES,
            Self::Paged => MAX_PAGED_EDGES,
        }
    }

    const fn logical(self) -> usize {
        match self {
            Self::Legacy => MAX_LOGICAL_EDGES,
            Self::Paged => MAX_PAGED_EDGES,
        }
    }

    pub(super) fn check(self, descriptions: usize, links: usize) -> Result<(), EvidenceError> {
        // Shared descriptions cannot expand the absolute occurrence bound
        if links > self.logical() || occupied_slots(descriptions, links) > self.slots() {
            return Err(EvidenceError::QuotaExceeded {
                field: "edges",
                maximum: self.slots(),
            });
        }
        Ok(())
    }
}

impl EdgeRows {
    pub(super) fn require_legacy(&self) -> Result<(), EvidenceError> {
        RelationshipPolicy::Legacy.check(self.descriptions, self.len())
    }
}

// Each collision chain stores the previous position plus one, with zero as
// its end marker. The high byte is free for the group position. Keeping both
// chains in eight bytes avoids padding on every retained relationship
const POSITION_MASK: u32 = (1 << 24) - 1;
const _: () = assert!(MAX_LOGICAL_EDGES <= POSITION_MASK as usize);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct EdgeLinks {
    pub(super) coarse_and_offset: u32,
    pub(super) exact: u32,
}

impl EdgeLinks {
    const fn coarse(self) -> u32 {
        self.coarse_and_offset & POSITION_MASK
    }

    pub(super) const fn offset(self) -> u8 {
        let [offset, ..] = self.coarse_and_offset.to_be_bytes();
        offset
    }
}

/// Description shared by an ordered group of incoming or outgoing edges
#[derive(Debug, Eq, Hash, PartialEq)]
pub struct EdgeDescription {
    /// Name of the directed relationship
    pub relation: String,
    /// Evidential status of this relationship
    pub status: EvidenceStatus,
    /// Exact explanation recorded for the relationship
    pub reason: String,
}

/// One logical relationship in insertion order, sharing only its immutable text and status
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetainedEdge {
    description: Arc<EdgeDescription>,
    /// Stable source node ID
    pub from: u64,
    /// Stable target node ID
    pub to: u64,
}

impl RetainedEdge {
    pub(super) const fn with_description(
        from: u64,
        to: u64,
        description: Arc<EdgeDescription>,
    ) -> Self {
        Self {
            description,
            from,
            to,
        }
    }

    pub(super) fn shared_description(&self) -> Arc<EdgeDescription> {
        Arc::clone(&self.description)
    }
}

impl Deref for RetainedEdge {
    type Target = EdgeDescription;

    fn deref(&self) -> &Self::Target {
        &self.description
    }
}

impl From<Edge> for RetainedEdge {
    fn from(edge: Edge) -> Self {
        Self {
            from: edge.from,
            to: edge.to,
            description: Arc::new(EdgeDescription {
                relation: edge.relation,
                status: edge.status,
                reason: edge.reason,
            }),
        }
    }
}

impl From<&RetainedEdge> for Edge {
    fn from(link: &RetainedEdge) -> Self {
        Self {
            from: link.from,
            to: link.to,
            relation: link.relation.clone(),
            status: link.status,
            reason: link.reason.clone(),
        }
    }
}

impl Serialize for RetainedEdge {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // Preserve canonical field order for existing Case IDs and checkpoint prefix hashes
        let mut record = serializer.serialize_struct("Edge", 5)?;
        record.serialize_field("from", &self.from)?;
        record.serialize_field("to", &self.to)?;
        record.serialize_field("relation", &self.relation)?;
        record.serialize_field("status", &self.status)?;
        record.serialize_field("reason", &self.reason)?;
        record.end()
    }
}

fn occupied_slots(descriptions: usize, links: usize) -> usize {
    descriptions.max(links.div_ceil(LINKS_PER_SLOT))
}

fn next_descriptions(
    current: usize,
    offset: u8,
    links: usize,
    policy: RelationshipPolicy,
) -> Result<usize, EvidenceError> {
    let next = current + usize::from(offset == 0);
    policy.check(next, links)?;
    Ok(next)
}

impl RetainedEdge {
    fn exact_key(&self, hash: &RandomState) -> EdgeIndexKey {
        edge_lookup_key(
            hash,
            self.from,
            self.to,
            &self.relation,
            self.status,
            Some(&self.reason),
        )
    }

    fn next_offset(&self, edge: &Edge, offset: u8) -> u8 {
        // Share the description when exactly one endpoint changes. Repeated
        // observations of the same pair retain their separate slot charge
        if offset + 1 == GROUP_SIZE
            || (self.from == edge.from) == (self.to == edge.to)
            || self.status != edge.status
            || self.relation != edge.relation
            || self.reason != edge.reason
        {
            return 0;
        }
        offset + 1
    }
}

// Publication and sealed replay check the live admission rule with only the last link
#[derive(Default)]
pub(in crate::evidence) struct EdgeGroupCounter {
    policy: RelationshipPolicy,
    last: Option<RetainedEdge>,
    offset: u8,
    descriptions: usize,
    links: usize,
}

impl EdgeGroupCounter {
    pub(in crate::evidence) fn paged() -> Self {
        Self {
            policy: RelationshipPolicy::Paged,
            ..Self::default()
        }
    }

    pub(in crate::evidence) fn observe(&mut self, edge: &Edge) -> Result<(), EvidenceError> {
        self.offset = self
            .last
            .as_ref()
            .map_or(0, |last| last.next_offset(edge, self.offset));
        self.descriptions =
            next_descriptions(self.descriptions, self.offset, self.links + 1, self.policy)?;
        self.links += 1;
        if self.offset == 0 {
            self.last = Some(RetainedEdge {
                from: edge.from,
                description: Arc::new(EdgeDescription {
                    relation: edge.relation.clone(),
                    status: edge.status,
                    reason: edge.reason.clone(),
                }),
                to: edge.to,
            });
        } else if let Some(last) = &mut self.last {
            last.from = edge.from;
            last.to = edge.to;
        }
        Ok(())
    }
}

impl Case {
    /// Allow an active recovery Case to retain up to [`MAX_PAGED_EDGES`] relationships
    ///
    /// On 64-bit targets the workspace also admits more nodes, blobs, source ranges
    /// and aggregate details. The memory budget and per-node limits still apply.
    /// Legacy JSON and snapshot formats retain their original limits. Use
    /// [`Case::requires_disk_graph`] to select SQLite for oversized Cases
    pub const fn enable_paged_relationships(&mut self) {
        self.edges.policy = RelationshipPolicy::Paged;
    }

    /// Upper bound for occupied relationship slots under the current admission policy
    #[must_use]
    pub const fn relationship_limit(&self) -> usize {
        self.edges.policy.slots()
    }

    /// Usage in the same units as [`Case::relationship_limit`]
    ///
    /// Grouped legacy Cases charge storage slots. Paged Cases count every
    /// logical occurrence, including repeated links that share their description
    #[must_use]
    pub fn relationship_usage(&self) -> usize {
        match self.edges.policy {
            RelationshipPolicy::Legacy => self.edge_slots(),
            RelationshipPolicy::Paged => self.edge_count(),
        }
    }

    pub(in crate::evidence) const fn logical_relationship_limit(&self) -> usize {
        self.edges.policy.logical()
    }

    /// Occupancy of the fuller of the description and link pools
    #[must_use]
    pub fn edge_slots(&self) -> usize {
        occupied_slots(self.edges.descriptions, self.edges.len())
    }

    /// Add a relationship, sharing descriptions across adjacent links with a common endpoint
    ///
    /// # Errors
    /// Returns an error for a missing endpoint, invalid text, exhausted capacity or storage failure
    pub fn add_edge(&mut self, edge: Edge) -> Result<(), EvidenceError> {
        if !self.has_node(edge.from) || !self.has_node(edge.to) {
            return Err(EvidenceError::MissingReference { kind: "node" });
        }
        validate_text(&edge.relation, MAX_RELATION_BYTES, "edge relation")?;
        validate_text(&edge.reason, MAX_REASON_BYTES, "edge reason")?;
        if self.should_spill_edges() {
            return self.append_spilled(edge);
        }
        let coarse = edge_index_key(&self.edge_hash, &edge, false);
        // Most endpoint pairs have a single reason. Keep the newest edge
        // directly at the coarse key and index an older reason only when
        // another edge displaces it, including on a coarse hash collision
        let displaced = self.edge_index.get(&coarse).copied();
        let exact = displaced
            .map(|index| {
                self.edges
                    .resident
                    .get(index as usize)
                    .map(|prior| prior.exact_key(&self.edge_hash))
                    .ok_or(EvidenceError::InvalidJson)
            })
            .transpose()?;
        let offset = self
            .edges
            .resident
            .last()
            .zip(self.edge_links.last())
            .map_or(0, |(last, links)| last.next_offset(&edge, links.offset()));
        let descriptions = next_descriptions(
            self.edges.descriptions,
            offset,
            self.edges.len() + 1,
            self.edges.policy,
        )?;
        let position =
            u32::try_from(self.edges.len()).map_err(|_| EvidenceError::ArithmeticOverflow {
                field: "edge position",
            })?;
        self.reserve_edge(exact.unwrap_or(coarse))?;
        let retained = self.retain_edge(edge, offset)?;
        // No fallible work remains once a group or its lookup heads become visible
        self.edges.descriptions = descriptions;
        self.edges.resident.push(retained);
        self.edge_index.insert(coarse, position);
        if let Some((prior, key)) = displaced.zip(exact) {
            let previous = self.edge_index.insert(key, prior);
            if let Some(links) = self.edge_links.get_mut(prior as usize) {
                links.exact = previous.map_or(0, |i| i + 1);
            }
        }
        self.edge_links.push(EdgeLinks {
            coarse_and_offset: displaced.map_or(0, |i| i + 1) | (u32::from(offset) << 24),
            exact: 0,
        });
        Ok(())
    }

    fn retain_edge(&mut self, edge: Edge, offset: u8) -> Result<RetainedEdge, EvidenceError> {
        if offset != 0 {
            let last = self
                .edges
                .resident
                .last()
                .ok_or(EvidenceError::InvalidJson)?;
            return Ok(RetainedEdge {
                from: edge.from,
                description: Arc::clone(&last.description),
                to: edge.to,
            });
        }
        let retained = RetainedEdge::from(edge);
        if let Some(memory) = &mut self.memory {
            memory.reserve_graph(memory::edge_payload(&retained)?)?;
        }
        Ok(retained)
    }

    fn reserve_edge(&mut self, key: EdgeIndexKey) -> Result<(), EvidenceError> {
        let additional = usize::from(!self.edge_index.contains_key(&key));
        if self.memory.is_none() {
            let failed = |_| EvidenceError::AllocationFailed {
                field: "evidence edges",
            };
            self.edges.resident.try_reserve(1).map_err(failed)?;
            self.edge_links.try_reserve(1).map_err(failed)?;
            self.edge_index.try_reserve(additional).map_err(failed)?;
            return Ok(());
        }
        memory::grow_vec(&mut self.memory, &mut self.edges.resident)?;
        memory::grow_vec(&mut self.memory, &mut self.edge_links)?;
        memory::grow_map_for(&mut self.memory, &mut self.edge_index, additional)
    }
    /// Check whether a relation with these endpoints and status is retained
    ///
    /// The original relation text is checked after the indexed hash lookup
    ///
    /// # Errors
    /// Returns an error if the retained relationship store cannot be read
    pub fn has_edge(
        &self,
        from: u64,
        to: u64,
        relation: &str,
        status: EvidenceStatus,
    ) -> Result<bool, EvidenceError> {
        self.find_edge(from, to, relation, status, None)
    }

    /// Check whether an edge with exactly these fields is retained in the Case
    ///
    /// Hash collisions are checked against the original edge text
    ///
    /// # Errors
    /// Returns an error if the retained relationship store cannot be read
    pub fn contains_exact_edge(
        &self,
        from: u64,
        to: u64,
        relation: &str,
        status: EvidenceStatus,
        reason: &str,
    ) -> Result<bool, EvidenceError> {
        self.find_edge(from, to, relation, status, Some(reason))
    }

    fn find_edge(
        &self,
        from: u64,
        to: u64,
        relation: &str,
        status: EvidenceStatus,
        reason: Option<&str>,
    ) -> Result<bool, EvidenceError> {
        // Hashes narrow the search; original edge fields decide equality
        let matches = |edge: &RetainedEdge| {
            edge.from == from
                && edge.to == to
                && edge.status == status
                && edge.relation == relation
                && reason.is_none_or(|reason| edge.reason == reason)
        };
        if self.edges.on_disk() {
            let key = edge_lookup_key(&self.edge_hash, from, to, relation, status, reason);
            return self
                .edges
                .lookup(key, reason.is_some(), (from, to), matches);
        }
        let key = edge_lookup_key(&self.edge_hash, from, to, relation, status, None);
        let mut position = self.edge_index.get(&key).copied();
        let mut head = true;
        while let Some(index) = position {
            let index = index as usize;
            let Some(edge) = self.edges.resident.get(index) else {
                return Err(EvidenceError::InvalidJson);
            };
            if matches(edge) {
                return Ok(true);
            }
            let Some(links) = self.edge_links.get(index) else {
                return Err(EvidenceError::InvalidJson);
            };
            position = match (reason, head) {
                (None, _) => links.coarse().checked_sub(1),
                (Some(_), true) => {
                    let exact =
                        edge_lookup_key(&self.edge_hash, from, to, relation, status, reason);
                    self.edge_index.get(&exact).copied()
                }
                (Some(_), false) => links.exact.checked_sub(1),
            };
            head = false;
        }
        Ok(false)
    }

    pub(super) fn truncate_edges(&mut self, length: usize, descriptions: usize) {
        if self.edges.on_disk() {
            self.edges.rewind(length);
            self.edges.descriptions = descriptions;
            return;
        }
        while self.edges.len() > length {
            let Some(edge) = self.edges.resident.pop() else {
                break;
            };
            let Some(links) = self.edge_links.pop() else {
                break;
            };
            self.edges.descriptions -= usize::from(links.offset() == 0);
            let coarse = edge_lookup_key(
                &self.edge_hash,
                edge.from,
                edge.to,
                &edge.relation,
                edge.status,
                None,
            );
            let Some(prior) = links.coarse().checked_sub(1) else {
                self.edge_index.remove(&coarse);
                continue;
            };
            // Undo the displacement in reverse insertion order. The restored
            // coarse head no longer belongs to the older-reasons chain
            self.edge_index.insert(coarse, prior);
            if let Some((older, previous)) = self
                .edges
                .resident
                .get(prior as usize)
                .zip(self.edge_links.get_mut(prior as usize))
            {
                let key = older.exact_key(&self.edge_hash);
                if let Some(position) = previous.exact.checked_sub(1) {
                    self.edge_index.insert(key, position);
                } else {
                    self.edge_index.remove(&key);
                }
                previous.exact = 0;
            }
        }
    }
}

pub(super) fn edge_index_key(hash: &RandomState, edge: &Edge, exact: bool) -> EdgeIndexKey {
    edge_lookup_key(
        hash,
        edge.from,
        edge.to,
        &edge.relation,
        edge.status,
        exact.then_some(edge.reason.as_str()),
    )
}

fn edge_lookup_key(
    hash: &RandomState,
    from: u64,
    to: u64,
    relation: &str,
    status: EvidenceStatus,
    reason: Option<&str>,
) -> EdgeIndexKey {
    // Disjoint chains must never overwrite one another, even on a hash collision
    // Full endpoint, text and status comparisons above resolve every bucket collision
    let bytes = hash
        .hash_one((from, to, relation, status, reason))
        .to_le_bytes();
    let [a, b, c, d, ..] = bytes;
    EdgeIndexKey((u32::from_le_bytes([a, b, c, d]) << 1) | u32::from(reason.is_some()))
}
