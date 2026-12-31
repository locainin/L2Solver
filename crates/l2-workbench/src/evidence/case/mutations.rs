//! Checked Case mutations for blobs, sources, nodes, edges, and limitations

use super::{
    Blob, Case, EvidenceError, MAX_LIMITATION_BYTES, MAX_LIMITATIONS, MAX_NODE_KIND_BYTES,
    MAX_SOURCE_ALIASES, MAX_SOURCES, Node, Source, SourceRange, encoded_details_length, memory,
    validate_content_id, validate_label, validate_text,
};
use crate::sha256;
use serde_json::Value;

#[derive(Clone, Copy)]
pub(super) struct NodePlan {
    pub(super) id: u64,
    total_details_bytes: usize,
    total_ranges: usize,
}

impl Case {
    /// Add one bounded content-addressed byte blob, deduplicating exact repeats
    ///
    /// # Errors
    /// Returns an error when the aggregate byte or blob-count limit is exceeded
    pub fn add_blob(&mut self, bytes: &[u8]) -> Result<String, EvidenceError> {
        let (id, should_add, next_size) = self.preflight_blob(bytes)?;
        if should_add {
            self.prepare_blob_graph()?;
            let prior_graph = self.reserve_blob_graph(&id)?;
            let retained = match self.copy_admitted_blob(bytes) {
                Ok(retained) => retained,
                Err(error) => {
                    self.restore_graph_memory(prior_graph);
                    return Err(error);
                }
            };
            self.commit_blob(id.clone(), retained, next_size);
        }
        Ok(id)
    }

    fn preflight_blob(&self, bytes: &[u8]) -> Result<(String, bool, usize), EvidenceError> {
        let id = format!("sha256:{}", sha256(bytes));
        self.preflight_blob_with_id(bytes, id)
    }

    fn preflight_blob_with_id(
        &self,
        bytes: &[u8],
        id: String,
    ) -> Result<(String, bool, usize), EvidenceError> {
        if let Some(existing) = self.blob(&id) {
            if existing.bytes != bytes {
                return Err(EvidenceError::HashCollision);
            }
            return Ok((id, false, self.blob_bytes));
        }
        let next_size =
            self.blob_bytes
                .checked_add(bytes.len())
                .ok_or(EvidenceError::ArithmeticOverflow {
                    field: "blob bytes",
                })?;
        if self.blobs.len() >= self.blob_count_limit() {
            return Err(EvidenceError::QuotaExceeded {
                field: "blobs",
                maximum: self.blob_count_limit(),
            });
        }
        if self
            .resource_limits
            .blob_bytes
            .is_some_and(|maximum| next_size > maximum)
        {
            return Err(EvidenceError::QuotaExceeded {
                field: "blob bytes",
                maximum: self.resource_limits.blob_bytes.unwrap_or(usize::MAX),
            });
        }
        Ok((id, true, next_size))
    }

    // Restore code owns a transient Case until every digest has passed
    // Reserve the final byte buffer once and charge it before reading data
    pub(in crate::evidence) fn restore_blob_buffer(
        &mut self,
        id: &String,
        length: usize,
    ) -> Result<Vec<u8>, EvidenceError> {
        if self.memory.is_some() {
            self.prepare_blob_graph()?;
            self.reserve_blob_graph(id)?;
            if let Some(memory) = &mut self.memory {
                memory.reserve_graph(id.capacity() - id.len())?;
            }
            self.reserve_blob_memory(length)?;
        } else {
            self.blobs
                .try_reserve(1)
                .map_err(|_| EvidenceError::AllocationFailed {
                    field: "snapshot blobs",
                })?;
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(length)
            .map_err(|_| EvidenceError::AllocationFailed {
                field: "snapshot blob bytes",
            })?;
        if self.memory.is_some() {
            self.reserve_blob_memory(bytes.capacity() - length)?;
        }
        Ok(bytes)
    }

    pub(in crate::evidence) fn commit_blob(
        &mut self,
        id: String,
        bytes: Vec<u8>,
        next_size: usize,
    ) {
        let index = self.blobs.len();
        self.blobs.push(Blob {
            id: id.clone(),
            bytes,
        });
        self.blob_index.insert(id, index);
        self.blob_bytes = next_size;
    }

    /// Add a source identity for a known full-source hash
    ///
    /// Identical hashes share one source record and retain other basenames as aliases
    ///
    /// # Errors
    /// Returns an error for invalid metadata, dangling blobs, conflicting duplicates,
    /// or a source-count or alias-count limit
    pub fn add_source(
        &mut self,
        label: &str,
        kind: &str,
        length: u64,
        sha256_hex: &str,
        blob: Option<&str>,
    ) -> Result<String, EvidenceError> {
        validate_label(label)?;
        validate_text(kind, 64, "source kind")?;
        let id = source_id(sha256_hex)?;
        if let Some(blob_id) = blob {
            let retained = self
                .blob(blob_id)
                .ok_or(EvidenceError::MissingReference { kind: "blob" })?;
            if blob_id != id || u64::try_from(retained.bytes.len()).ok() != Some(length) {
                return Err(EvidenceError::SourceMetadataConflict);
            }
        }
        if let Some(index) = self.source_index.get(&id).copied() {
            self.merge_source(index, label, kind, length, blob)?;
            return Ok(id);
        }
        if self.sources.len() >= MAX_SOURCES {
            return Err(EvidenceError::QuotaExceeded {
                field: "sources",
                maximum: MAX_SOURCES,
            });
        }
        memory::grow_vec(&mut self.memory, &mut self.sources)?;
        memory::grow_map(&mut self.memory, &mut self.source_index)?;
        if let Some(memory) = &mut self.memory {
            let bytes = id
                .len()
                .checked_mul(2)
                .and_then(|bytes| bytes.checked_add(label.len()))
                .and_then(|bytes| bytes.checked_add(kind.len()))
                .and_then(|bytes| bytes.checked_add(blob.map_or(0, str::len)))
                .ok_or(EvidenceError::ArithmeticOverflow {
                    field: "Case memory bytes",
                })?;
            memory.reserve_graph(bytes)?;
        }
        let index = self.sources.len();
        self.sources.push(Source {
            id: id.clone(),
            label: label.to_owned(),
            aliases: Vec::new(),
            kind: kind.to_owned(),
            length,
            blob: blob.map(str::to_owned),
        });
        self.source_index.insert(id.clone(), index);
        Ok(id)
    }

    fn merge_source(
        &mut self,
        index: usize,
        label: &str,
        kind: &str,
        length: u64,
        blob_value: Option<&str>,
    ) -> Result<(), EvidenceError> {
        let existing = self
            .sources
            .get(index)
            .ok_or(EvidenceError::SourceMetadataConflict)?;
        if existing.kind != kind || existing.length != length {
            return Err(EvidenceError::SourceMetadataConflict);
        }
        if let Some(existing_blob) = &existing.blob
            && blob_value.is_some_and(|candidate| candidate != existing_blob)
        {
            return Err(EvidenceError::SourceMetadataConflict);
        }
        let needs_alias =
            existing.label != label && !existing.aliases.iter().any(|alias| alias == label);
        if needs_alias && existing.aliases.len() == MAX_SOURCE_ALIASES {
            return Err(EvidenceError::QuotaExceeded {
                field: "source aliases",
                maximum: MAX_SOURCE_ALIASES,
            });
        }
        let attaches_blob = existing.blob.is_none() && blob_value.is_some();
        if needs_alias || attaches_blob {
            self.snapshot_source_mutation(index)?;
        }
        if needs_alias {
            let existing = self
                .sources
                .get_mut(index)
                .ok_or(EvidenceError::SourceMetadataConflict)?;
            memory::grow_vec(&mut self.memory, &mut existing.aliases)?;
        }
        if let Some(memory) = &mut self.memory {
            let alias_bytes = if needs_alias { label.len() } else { 0 };
            let blob_bytes = if attaches_blob {
                blob_value.map_or(0, str::len)
            } else {
                0
            };
            memory.reserve_graph(alias_bytes.checked_add(blob_bytes).ok_or(
                EvidenceError::ArithmeticOverflow {
                    field: "Case memory bytes",
                },
            )?)?;
        }
        let existing = self
            .sources
            .get_mut(index)
            .ok_or(EvidenceError::SourceMetadataConflict)?;
        if existing.blob.is_none() {
            existing.blob = blob_value.map(str::to_owned);
        }
        if needs_alias {
            existing.aliases.push(label.to_owned());
            existing.aliases.sort_unstable();
        }
        Ok(())
    }

    /// Bind one source to the basename used by the current request
    ///
    /// Prior aliases are cleared while content identity and source ranges remain unchanged
    ///
    /// # Errors
    /// Returns an error when the source identity or basename is invalid or the source is absent
    pub fn rebind_source_label(
        &mut self,
        source_id: &str,
        label: &str,
    ) -> Result<(), EvidenceError> {
        validate_content_id(source_id)?;
        validate_label(label)?;
        let index = self
            .source_index
            .get(source_id)
            .copied()
            .ok_or(EvidenceError::MissingReference { kind: "source" })?;
        let source = self
            .sources
            .get(index)
            .ok_or(EvidenceError::SourceMetadataConflict)?;
        let changed = source.label != label;
        if changed || !source.aliases.is_empty() {
            self.snapshot_source_mutation(index)?;
        }
        let source = self
            .sources
            .get_mut(index)
            .ok_or(EvidenceError::SourceMetadataConflict)?;
        if let Some(memory) = &mut self.memory {
            let old_label = if changed { source.label.capacity() } else { 0 };
            let released = source
                .aliases
                .iter()
                .try_fold(old_label, |total, alias| {
                    total.checked_add(alias.capacity())
                })
                .ok_or(EvidenceError::ArithmeticOverflow {
                    field: "Case memory bytes",
                })?;
            let prior = memory.graph_bytes();
            let replacement = if changed {
                memory.reserve_graph(label.len())?;
                let replacement = label.to_owned();
                if let Err(error) = memory.reserve_graph(replacement.capacity() - label.len()) {
                    memory.restore_graph(prior);
                    return Err(error);
                }
                Some(replacement)
            } else {
                None
            };
            if let Some(replacement) = replacement {
                source.label = replacement;
            }
            source.aliases.clear();
            memory.release_graph(released)?;
            return Ok(());
        }
        if changed {
            label.clone_into(&mut source.label);
        }
        source.aliases.clear();
        Ok(())
    }

    // A short mapped span can come from a very large reconstruction buffer
    // Only the retained range and exact identifiers belong to the paged Case
    fn retained_ranges(&self, mut ranges: Vec<SourceRange>) -> Vec<SourceRange> {
        if self.is_paged() {
            for range in &mut ranges {
                range.source.shrink_to_fit();
            }
            ranges.shrink_to_fit();
        }
        ranges
    }

    /// Add one observation with checked source, blob, and detail references
    ///
    /// # Errors
    /// Returns an error when a reference, range, string, or node quota is invalid
    pub fn add_node(
        &mut self,
        kind: &str,
        blob: Option<&str>,
        ranges: Vec<SourceRange>,
        details: Value,
    ) -> Result<u64, EvidenceError> {
        let plan = self.plan_node(kind, blob, None, &ranges, &details)?;
        let ranges = self.retained_ranges(ranges);
        self.admit_node_memory(kind, blob, &ranges, ranges.capacity(), &details)?;
        Ok(self.commit_node(kind, blob, ranges, details, plan))
    }

    pub(in crate::evidence) fn replace_node_details(
        &mut self,
        id: u64,
        details: Value,
    ) -> Result<(), EvidenceError> {
        let index = id
            .checked_sub(1)
            .and_then(|value| usize::try_from(value).ok())
            .ok_or(EvidenceError::InvalidNodeId)?;
        let previous = self.nodes.get(index).ok_or(EvidenceError::InvalidNodeId)?;
        let previous_length = encoded_details_length(&previous.details)?;
        let next_length = encoded_details_length(&details)?;
        let remaining = self.details_bytes.checked_sub(previous_length).ok_or(
            EvidenceError::InconsistentResourceCount {
                field: "details bytes",
            },
        )?;
        let total_length = self.checked_details_total(remaining, next_length)?;
        let graph_change = if self.memory.is_some() {
            Some((
                memory::value_bytes(&previous.details)?,
                memory::value_bytes(&details)?,
            ))
        } else {
            None
        };
        if let (Some(memory), Some((before, after))) = (&mut self.memory, graph_change)
            && after > before
        {
            memory.reserve_graph(after - before)?;
        }
        let node = self
            .nodes
            .get_mut(index)
            .ok_or(EvidenceError::InvalidNodeId)?;
        node.details = details;
        self.details_bytes = total_length;
        if let (Some(memory), Some((before, after))) = (&mut self.memory, graph_change)
            && before > after
        {
            memory.release_graph(before - after)?;
        }
        Ok(())
    }

    /// Add one byte blob and its observation atomically under all case quotas
    ///
    /// # Errors
    /// Returns an error when the blob, node, range, reference, or details limits fail
    pub fn add_bytes_node(
        &mut self,
        kind: &str,
        bytes: &[u8],
        ranges: Vec<SourceRange>,
        details: Value,
    ) -> Result<u64, EvidenceError> {
        let id = format!("sha256:{}", sha256(bytes));
        self.add_bytes_node_with_digest(kind, bytes, id, ranges, details)
    }

    pub(in crate::evidence) fn add_bytes_node_with_digest(
        &mut self,
        kind: &str,
        bytes: &[u8],
        id: String,
        ranges: Vec<SourceRange>,
        details: Value,
    ) -> Result<u64, EvidenceError> {
        let (blob_id, should_add, next_blob_bytes) = self.preflight_blob_with_id(bytes, id)?;
        let plan = self.plan_node(kind, Some(&blob_id), Some(&blob_id), &ranges, &details)?;
        let ranges = self.retained_ranges(ranges);
        if should_add {
            self.prepare_blob_graph()?;
        }
        let prior_graph =
            self.admit_node_memory(kind, Some(&blob_id), &ranges, ranges.capacity(), &details)?;
        if should_add {
            if let Err(error) = self.reserve_blob_graph(&blob_id) {
                self.restore_graph_memory(prior_graph);
                return Err(error);
            }
            let retained = match self.copy_admitted_blob(bytes) {
                Ok(retained) => retained,
                Err(error) => {
                    self.restore_graph_memory(prior_graph);
                    return Err(error);
                }
            };
            self.commit_blob(blob_id.clone(), retained, next_blob_bytes);
        }
        Ok(self.commit_node(kind, Some(&blob_id), ranges, details, plan))
    }

    pub(super) fn plan_node(
        &self,
        kind: &str,
        blob: Option<&str>,
        uncommitted_blob: Option<&str>,
        ranges: &[SourceRange],
        details: &Value,
    ) -> Result<NodePlan, EvidenceError> {
        validate_text(kind, MAX_NODE_KIND_BYTES, "node kind")?;
        if self.nodes.len() >= self.node_limit() {
            return Err(EvidenceError::QuotaExceeded {
                field: "nodes",
                maximum: self.node_limit(),
            });
        }
        if let Some(blob_id) = blob
            && !self.blob_index.contains_key(blob_id)
            && uncommitted_blob != Some(blob_id)
        {
            return Err(EvidenceError::MissingReference { kind: "blob" });
        }
        super::validate_range_count(kind, details, ranges.len())?;
        let total_ranges = self.checked_range_total(self.range_count, ranges)?;
        let details_bytes = encoded_details_length(details)?;
        let total_details_bytes = self.checked_details_total(self.details_bytes, details_bytes)?;
        let id = u64::try_from(self.nodes.len())
            .ok()
            .and_then(|count| count.checked_add(1))
            .ok_or(EvidenceError::ArithmeticOverflow { field: "nodes" })?;
        Ok(NodePlan {
            id,
            total_details_bytes,
            total_ranges,
        })
    }

    fn commit_node(
        &mut self,
        kind: &str,
        blob: Option<&str>,
        ranges: Vec<SourceRange>,
        details: Value,
        plan: NodePlan,
    ) -> u64 {
        self.commit_owned_node(
            kind.to_owned(),
            blob.map(str::to_owned),
            ranges,
            details,
            plan,
        )
    }

    pub(super) fn commit_owned_node(
        &mut self,
        kind: String,
        blob: Option<String>,
        ranges: Vec<SourceRange>,
        details: Value,
        plan: NodePlan,
    ) -> u64 {
        self.nodes.push(Node {
            id: plan.id,
            kind,
            blob,
            ranges,
            details,
        });
        self.details_bytes = plan.total_details_bytes;
        self.range_count = plan.total_ranges;
        plan.id
    }

    /// Add a bounded case-level limitation statement, deduplicating exact repeats
    ///
    /// # Errors
    /// Returns an error when the text or limitation-count limit is exceeded
    pub fn add_limitation(&mut self, limitation: &str) -> Result<(), EvidenceError> {
        validate_text(limitation, MAX_LIMITATION_BYTES, "limitation")?;
        if self.limitations.iter().any(|item| item == limitation) {
            return Ok(());
        }
        if self.limitations.len() == MAX_LIMITATIONS {
            return Err(EvidenceError::QuotaExceeded {
                field: "limitations",
                maximum: MAX_LIMITATIONS,
            });
        }
        memory::grow_vec(&mut self.memory, &mut self.limitations)?;
        if let Some(memory) = &mut self.memory {
            memory.reserve_graph(limitation.len())?;
        }
        self.limitations.push(limitation.to_owned());
        Ok(())
    }

    // Restore every validated observation in order, including duplicate
    // statements from serialized cases. Interactive additions deduplicate
    pub(in crate::evidence) fn restore_limitation(
        &mut self,
        limitation: std::borrow::Cow<'_, str>,
    ) -> Result<(), EvidenceError> {
        if self.memory.is_some() {
            memory::grow_vec(&mut self.memory, &mut self.limitations)?;
            if let Some(memory) = &mut self.memory {
                memory.reserve_graph(limitation.len())?;
            }
        } else {
            self.limitations
                .try_reserve(1)
                .map_err(|_| EvidenceError::AllocationFailed {
                    field: "snapshot limitations",
                })?;
        }
        let value = limitation.into_owned();
        if let Some(memory) = &mut self.memory {
            memory.reserve_graph(value.capacity() - value.len())?;
        }
        self.limitations.push(value);
        Ok(())
    }

    /// Mark collection incomplete after recording a validated reason
    ///
    /// Completeness only moves from true to false. Adding the reason first keeps
    /// the state unchanged if its text or the limitation budget is invalid
    ///
    /// # Errors
    /// Returns an error when the reason is invalid or no limitation slot remains
    pub fn mark_incomplete(&mut self, reason: &str) -> Result<(), EvidenceError> {
        self.add_limitation(reason)?;
        self.collection_complete = false;
        Ok(())
    }
}

fn source_id(sha256_hex: &str) -> Result<String, EvidenceError> {
    if !crate::hashing::is_sha256_digest(sha256_hex) {
        return Err(EvidenceError::InvalidDigest);
    }
    Ok(format!("sha256:{sha256_hex}"))
}

pub(super) fn copy_blob_bytes(bytes: &[u8]) -> Result<Vec<u8>, EvidenceError> {
    let mut retained = Vec::new();
    retained
        .try_reserve_exact(bytes.len())
        .map_err(|_| EvidenceError::AllocationFailed {
            field: "blob bytes",
        })?;
    retained.extend_from_slice(bytes);
    Ok(retained)
}
