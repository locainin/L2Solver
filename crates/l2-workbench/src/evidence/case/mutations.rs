//! Checked Case mutations for blobs, sources, nodes, edges, and limitations

use super::{
    Blob, Case, Edge, EdgeLinks, EvidenceError, MAX_BLOBS, MAX_EDGES, MAX_LIMITATION_BYTES,
    MAX_LIMITATIONS, MAX_NODE_DETAILS_BYTES, MAX_NODE_KIND_BYTES, MAX_NODE_RANGES, MAX_NODES,
    MAX_REASON_BYTES, MAX_RELATION_BYTES, MAX_SOURCE_ALIASES, MAX_SOURCES, MAX_TOTAL_DETAILS_BYTES,
    MAX_TOTAL_SOURCE_RANGES, Node, Source, SourceRange, encoded_details_length, memory,
    query::edge_index_key, validate_content_id, validate_label, validate_text,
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
        if self.blobs.len() >= MAX_BLOBS {
            return Err(EvidenceError::QuotaExceeded {
                field: "blobs",
                maximum: MAX_BLOBS,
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

    pub(super) fn commit_blob(&mut self, id: String, bytes: Vec<u8>, next_size: usize) {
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
        if next_length > MAX_NODE_DETAILS_BYTES {
            return Err(EvidenceError::NodeDetailsTooLarge {
                length: next_length,
                maximum: MAX_NODE_DETAILS_BYTES,
            });
        }
        let total_length = self
            .details_bytes
            .checked_sub(previous_length)
            .and_then(|length| length.checked_add(next_length))
            .ok_or(EvidenceError::TotalDetailsTooLarge {
                length: usize::MAX,
                maximum: MAX_TOTAL_DETAILS_BYTES,
            })?;
        if total_length > MAX_TOTAL_DETAILS_BYTES {
            return Err(EvidenceError::TotalDetailsTooLarge {
                length: total_length,
                maximum: MAX_TOTAL_DETAILS_BYTES,
            });
        }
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
        let (blob_id, should_add, next_blob_bytes) = self.preflight_blob(bytes)?;
        let plan = self.plan_node(kind, Some(&blob_id), Some(&blob_id), &ranges, &details)?;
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
        if self.nodes.len() >= MAX_NODES {
            return Err(EvidenceError::QuotaExceeded {
                field: "nodes",
                maximum: MAX_NODES,
            });
        }
        if let Some(blob_id) = blob
            && !self.blob_index.contains_key(blob_id)
            && uncommitted_blob != Some(blob_id)
        {
            return Err(EvidenceError::MissingReference { kind: "blob" });
        }
        if ranges.len() > MAX_NODE_RANGES {
            return Err(EvidenceError::QuotaExceeded {
                field: "node source ranges",
                maximum: MAX_NODE_RANGES,
            });
        }
        let total_ranges = self.range_count.checked_add(ranges.len()).ok_or(
            EvidenceError::ArithmeticOverflow {
                field: "source ranges",
            },
        )?;
        if total_ranges > MAX_TOTAL_SOURCE_RANGES {
            return Err(EvidenceError::QuotaExceeded {
                field: "source ranges",
                maximum: MAX_TOTAL_SOURCE_RANGES,
            });
        }
        for range in ranges {
            self.validate_range(range)?;
        }
        let details_bytes = encoded_details_length(details)?;
        let total_details_bytes = self.details_bytes.checked_add(details_bytes).ok_or(
            EvidenceError::TotalDetailsTooLarge {
                length: usize::MAX,
                maximum: MAX_TOTAL_DETAILS_BYTES,
            },
        )?;
        if total_details_bytes > MAX_TOTAL_DETAILS_BYTES {
            return Err(EvidenceError::TotalDetailsTooLarge {
                length: total_details_bytes,
                maximum: MAX_TOTAL_DETAILS_BYTES,
            });
        }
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

    /// Add an evidence relation between existing graph nodes
    ///
    /// # Errors
    /// Returns an error when an endpoint, string, or edge quota is invalid
    pub fn add_edge(&mut self, edge: Edge) -> Result<(), EvidenceError> {
        if self.edges.len() == MAX_EDGES {
            return Err(EvidenceError::QuotaExceeded {
                field: "edges",
                maximum: MAX_EDGES,
            });
        }
        if !self.has_node(edge.from) || !self.has_node(edge.to) {
            return Err(EvidenceError::MissingReference { kind: "node" });
        }
        validate_text(&edge.relation, MAX_RELATION_BYTES, "edge relation")?;
        validate_text(&edge.reason, MAX_REASON_BYTES, "edge reason")?;
        let coarse_key = edge_index_key(&self.edge_hash, &edge, false);
        let exact_key = edge_index_key(&self.edge_hash, &edge, true);
        if self.memory.is_some() {
            let new_index_entries = usize::from(!self.edge_index.contains_key(&coarse_key))
                + usize::from(!self.edge_index.contains_key(&exact_key));
            let payload = memory::edge_payload(&edge)?;
            memory::grow_vec(&mut self.memory, &mut self.edges)?;
            memory::grow_vec(&mut self.memory, &mut self.edge_links)?;
            memory::grow_map_for(&mut self.memory, &mut self.edge_index, new_index_entries)?;
            if let Some(memory) = &mut self.memory {
                memory.reserve_graph(payload)?;
            }
        }
        let position = self.edges.len();
        let links = EdgeLinks {
            coarse: self
                .edge_index
                .get(&coarse_key)
                .map_or(0, |index| index + 1),
            exact: self.edge_index.get(&exact_key).map_or(0, |index| index + 1),
        };
        self.edges.push(edge);
        self.edge_links.push(links);
        // Prior positions let rollback restore both lookup paths without cloning edge text
        self.edge_index.insert(coarse_key, position);
        self.edge_index.insert(exact_key, position);
        Ok(())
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
