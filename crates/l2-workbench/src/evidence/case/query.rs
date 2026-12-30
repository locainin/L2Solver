//! Indexed Case lookups, index reconstruction

use super::{Blob, Case, EvidenceError, MAX_SOURCES, Node, Source};
use std::collections::HashMap;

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

    pub(in crate::evidence) fn source(&self, id: &str) -> Option<&Source> {
        self.source_index
            .get(id)
            .and_then(|index| self.sources.get(*index))
    }

    pub(super) fn rebuild_indexes(&mut self) -> Result<(), EvidenceError> {
        if self.blobs.len() > self.blob_count_limit() || self.sources.len() > MAX_SOURCES {
            return Err(EvidenceError::QuotaExceeded {
                field: "source or blob records",
                maximum: self.blob_count_limit(),
            });
        }
        let range_count = self.nodes.iter().try_fold(0_usize, |total, node| {
            let count =
                total
                    .checked_add(node.ranges.len())
                    .ok_or(EvidenceError::ArithmeticOverflow {
                        field: "source ranges",
                    })?;
            if count > self.source_range_limit() {
                return Err(EvidenceError::QuotaExceeded {
                    field: "source ranges",
                    maximum: self.source_range_limit(),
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
        self.blob_index = blob_index;
        self.source_index = source_index;
        self.range_count = range_count;
        Ok(())
    }
}
