//! Indexed Case lookups, edge collision chains, and index reconstruction

use super::{
    Blob, Case, Edge, EdgeIndexKey, EdgeLinks, EvidenceError, EvidenceStatus, MAX_BLOBS,
    MAX_SOURCES, MAX_TOTAL_SOURCE_RANGES, Node, Source,
};
use std::{
    collections::{HashMap, hash_map::RandomState},
    hash::BuildHasher,
};

impl Case {
    pub(super) fn has_node(&self, id: u64) -> bool {
        self.node(id).is_some()
    }

    /// Return one retained evidence node by its stable Case-local identifier
    ///
    /// Node identifiers are sequential, so lookup does not scan the evidence graph
    #[must_use]
    pub fn node(&self, id: u64) -> Option<&Node> {
        id.checked_sub(1)
            .and_then(|index| usize::try_from(index).ok())
            .and_then(|index| self.nodes.get(index))
            .filter(|node| node.id == id)
    }

    /// Return one retained blob by its stable content identifier
    #[must_use]
    pub fn blob(&self, id: &str) -> Option<&Blob> {
        self.blob_index
            .get(id)
            .and_then(|index| self.blobs.get(*index))
    }

    pub(in crate::evidence) fn blob_position(&self, id: &str) -> Option<usize> {
        self.blob_index.get(id).copied()
    }

    pub(in crate::evidence) fn source_position(&self, id: &str) -> Option<usize> {
        self.source_index.get(id).copied()
    }

    /// Check whether a relation with these endpoints and status is retained
    ///
    /// The original relation text is checked after the indexed hash lookup
    #[must_use]
    pub fn has_edge(&self, from: u64, to: u64, relation: &str, status: EvidenceStatus) -> bool {
        self.find_edge(from, to, relation, status, None)
    }

    /// Check whether an edge with exactly these fields is retained in the Case
    ///
    /// Hash collisions are checked against the original edge text
    #[must_use]
    pub fn contains_exact_edge(
        &self,
        from: u64,
        to: u64,
        relation: &str,
        status: EvidenceStatus,
        reason: &str,
    ) -> bool {
        self.find_edge(from, to, relation, status, Some(reason))
    }

    fn find_edge(
        &self,
        from: u64,
        to: u64,
        relation: &str,
        status: EvidenceStatus,
        reason: Option<&str>,
    ) -> bool {
        // Hashes narrow the search; original edge fields decide equality
        let key = edge_lookup_key(&self.edge_hash, from, to, relation, status, reason);
        let mut position = self.edge_index.get(&key).copied();
        while let Some(index) = position {
            let Some(edge) = self.edges.get(index) else {
                return false;
            };
            if edge.relation == relation && reason.is_none_or(|reason| edge.reason == reason) {
                return true;
            }
            let Some(links) = self.edge_links.get(index) else {
                return false;
            };
            position = if reason.is_some() {
                links.exact.checked_sub(1)
            } else {
                links.coarse.checked_sub(1)
            };
        }
        false
    }

    pub(super) fn truncate_edges(&mut self, length: usize) {
        while self.edges.len() > length {
            let Some(edge) = self.edges.pop() else {
                break;
            };
            let Some(links) = self.edge_links.pop() else {
                break;
            };
            let coarse_key = edge_index_key(&self.edge_hash, &edge, false);
            let exact_key = edge_index_key(&self.edge_hash, &edge, true);
            restore_edge_head(&mut self.edge_index, coarse_key, links.coarse);
            restore_edge_head(&mut self.edge_index, exact_key, links.exact);
        }
    }

    pub(in crate::evidence) fn source(&self, id: &str) -> Option<&Source> {
        self.source_index
            .get(id)
            .and_then(|index| self.sources.get(*index))
    }

    pub(super) fn rebuild_indexes(&mut self) -> Result<(), EvidenceError> {
        if self.blobs.len() > MAX_BLOBS || self.sources.len() > MAX_SOURCES {
            return Err(EvidenceError::QuotaExceeded {
                field: "source or blob records",
                maximum: MAX_BLOBS,
            });
        }
        let range_count = self.nodes.iter().try_fold(0_usize, |total, node| {
            let count =
                total
                    .checked_add(node.ranges.len())
                    .ok_or(EvidenceError::ArithmeticOverflow {
                        field: "source ranges",
                    })?;
            if count > MAX_TOTAL_SOURCE_RANGES {
                return Err(EvidenceError::QuotaExceeded {
                    field: "source ranges",
                    maximum: MAX_TOTAL_SOURCE_RANGES,
                });
            }
            Ok(count)
        })?;
        let mut blob_index = HashMap::with_capacity(self.blobs.len());
        for (index, blob) in self.blobs.iter().enumerate() {
            if blob_index.insert(blob.id.clone(), index).is_some() {
                return Err(EvidenceError::HashMismatch);
            }
        }
        let mut source_index = HashMap::with_capacity(self.sources.len());
        for (index, source) in self.sources.iter().enumerate() {
            if source_index.insert(source.id.clone(), index).is_some() {
                return Err(EvidenceError::HashMismatch);
            }
        }
        let mut edge_index = HashMap::with_capacity(self.edges.len() * 2);
        let mut edge_links = Vec::with_capacity(self.edges.len());
        for (position, edge) in self.edges.iter().enumerate() {
            let coarse_key = edge_index_key(&self.edge_hash, edge, false);
            let exact_key = edge_index_key(&self.edge_hash, edge, true);
            edge_links.push(EdgeLinks {
                coarse: edge_index.get(&coarse_key).map_or(0, |index| index + 1),
                exact: edge_index.get(&exact_key).map_or(0, |index| index + 1),
            });
            edge_index.insert(coarse_key, position);
            edge_index.insert(exact_key, position);
        }
        self.blob_index = blob_index;
        self.edge_index = edge_index;
        self.edge_links = edge_links;
        self.source_index = source_index;
        self.range_count = range_count;
        Ok(())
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
    EdgeIndexKey {
        from,
        to,
        relation_hash: hash.hash_one(relation),
        reason_hash: reason.map_or(0, |reason| hash.hash_one(reason)),
        status: status_index(status),
        exact: reason.is_some(),
    }
}

fn restore_edge_head(index: &mut HashMap<EdgeIndexKey, usize>, key: EdgeIndexKey, previous: usize) {
    if let Some(position) = previous.checked_sub(1) {
        index.insert(key, position);
    } else {
        index.remove(&key);
    }
}

const fn status_index(status: EvidenceStatus) -> u8 {
    match status {
        EvidenceStatus::Observed => 0,
        EvidenceStatus::Hypothesis => 1,
        EvidenceStatus::ConstraintSatisfied => 2,
        EvidenceStatus::ConstraintFailed => 3,
        EvidenceStatus::Unresolved => 4,
    }
}
