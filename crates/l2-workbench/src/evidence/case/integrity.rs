//! Full Case integrity validation and canonical field validation helpers

use super::{
    Case, EvidenceError, EvidenceStatus, MAX_LIMITATION_BYTES, MAX_LIMITATIONS,
    MAX_NODE_DETAILS_BYTES, MAX_NODE_KIND_BYTES, MAX_NODE_RANGES, MAX_REASON_BYTES,
    MAX_RELATION_BYTES, MAX_SOURCE_ALIASES, MAX_SOURCE_LABEL_BYTES, MAX_SOURCES, Node,
    SCHEMA_VERSION, SourceRange, validation,
};
use crate::serialization::CountWriter;
use serde_json::Value;

// Dechunking can split a single packet into many disjoint source intervals.
// Keep the ordinary observation cap for other nodes and the case-wide bound
// for a body referencing its exact chunk receipt. Every extent is still checked
pub(in crate::evidence) fn validate_range_count(
    kind: &str,
    details: &Value,
    count: usize,
) -> Result<(), EvidenceError> {
    if count <= MAX_NODE_RANGES {
        return Ok(());
    }
    let maximum = if kind == "http_body"
        && details
            .get("input_ranges_receipt")
            .and_then(Value::as_u64)
            .is_some_and(|id| id != 0)
    {
        super::MAX_TOTAL_SOURCE_RANGES
    } else {
        MAX_NODE_RANGES
    };
    if count > maximum {
        return Err(EvidenceError::QuotaExceeded {
            field: "node source ranges",
            maximum,
        });
    }
    Ok(())
}

impl Case {
    // Imported graphs and live appends use the same aggregate and extent checks
    pub(super) fn checked_range_total(
        &self,
        previous: usize,
        ranges: &[SourceRange],
    ) -> Result<usize, EvidenceError> {
        let total =
            previous
                .checked_add(ranges.len())
                .ok_or(EvidenceError::ArithmeticOverflow {
                    field: "source ranges",
                })?;
        if total > self.source_range_limit() {
            return Err(EvidenceError::QuotaExceeded {
                field: "source ranges",
                maximum: self.source_range_limit(),
            });
        }
        for range in ranges {
            let source = self
                .source(&range.source)
                .ok_or(EvidenceError::MissingReference { kind: "source" })?;
            validate_extent(range, source.length)?;
        }
        Ok(total)
    }

    pub(super) fn checked_details_total(
        &self,
        previous: usize,
        additional: usize,
    ) -> Result<usize, EvidenceError> {
        let maximum = self.details_limit();
        let length =
            previous
                .checked_add(additional)
                .ok_or(EvidenceError::TotalDetailsTooLarge {
                    length: usize::MAX,
                    maximum,
                })?;
        if length > maximum {
            return Err(EvidenceError::TotalDetailsTooLarge { length, maximum });
        }
        Ok(length)
    }

    /// Validate all serialized values, source hashes, graph references, and byte bounds
    ///
    /// # Errors
    /// Returns an error when any source, node, edge, hash, or quota invariant is broken
    pub fn validate(&self) -> Result<(), EvidenceError> {
        self.validate_inner(true).map(|_| ())
    }

    pub(super) fn validate_inner(
        &self,
        check_counts: bool,
    ) -> Result<(usize, usize), EvidenceError> {
        let totals = self.validate_resident_sections(check_counts)?;
        self.validate_edges()?;
        Ok(totals)
    }

    // A pinned workspace already verified every link while restoring the graph
    pub(in crate::evidence) fn validate_resident_sections(
        &self,
        check_counts: bool,
    ) -> Result<(usize, usize), EvidenceError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(EvidenceError::UnsupportedSchema {
                found: self.schema_version,
                expected: SCHEMA_VERSION,
            });
        }
        if self.resource_limits.blob_bytes == Some(0) {
            return Err(EvidenceError::InvalidResourceLimit {
                field: "blob bytes",
            });
        }
        self.edges
            .policy
            .check(self.edges.descriptions, self.edge_count())?;
        for (count, maximum, field) in [
            (self.sources.len(), MAX_SOURCES, "sources"),
            (self.blobs.len(), self.blob_count_limit(), "blobs"),
            (self.nodes.len(), self.node_limit(), "nodes"),
            (self.limitations.len(), MAX_LIMITATIONS, "limitations"),
        ] {
            if count > maximum {
                return Err(EvidenceError::QuotaExceeded { field, maximum });
            }
        }
        if self.blob_index.len() != self.blobs.len()
            || self.source_index.len() != self.sources.len()
        {
            return Err(EvidenceError::HashMismatch);
        }
        let mut referenced_blobs =
            validation::BlobReferences::new(self.blobs.len(), self.memory.as_ref())?;
        let total_blob_bytes = self.validate_blobs(check_counts)?;
        self.validate_sources(&mut referenced_blobs)?;
        let total_details = self.validate_nodes(&mut referenced_blobs, check_counts)?;
        self.verify_payloads()?;
        for limitation in &self.limitations {
            validate_text(limitation, MAX_LIMITATION_BYTES, "limitation")?;
        }
        if referenced_blobs.len() != self.blobs.len() {
            return Err(EvidenceError::OrphanBlob);
        }
        Ok((total_blob_bytes, total_details))
    }

    fn validate_blobs(&self, check_count: bool) -> Result<usize, EvidenceError> {
        let mut total_bytes = 0_usize;
        for (index, blob) in self.blobs.iter().enumerate() {
            validate_content_id(&blob.id)?;
            if !blob
                .id
                .strip_prefix("sha256:")
                .is_some_and(|digest| crate::hashing::sha256_matches(&blob.bytes, digest))
                || self.blob_index.get(&blob.id) != Some(&index)
            {
                return Err(EvidenceError::HashMismatch);
            }
            total_bytes = total_bytes.checked_add(blob.bytes.len()).ok_or(
                EvidenceError::ArithmeticOverflow {
                    field: "blob bytes",
                },
            )?;
        }
        if check_count && total_bytes != self.blob_bytes {
            return Err(EvidenceError::InconsistentResourceCount {
                field: "blob bytes",
            });
        }
        if self
            .resource_limits
            .blob_bytes
            .is_some_and(|maximum| total_bytes > maximum)
        {
            return Err(EvidenceError::QuotaExceeded {
                field: "blob bytes",
                maximum: self.resource_limits.blob_bytes.unwrap_or(usize::MAX),
            });
        }
        Ok(total_bytes)
    }

    fn validate_sources(
        &self,
        referenced_blobs: &mut validation::BlobReferences,
    ) -> Result<(), EvidenceError> {
        for (index, source) in self.sources.iter().enumerate() {
            validate_source_fields(source)?;
            if self.source_index.get(&source.id) != Some(&index) {
                return Err(EvidenceError::HashMismatch);
            }
            if let Some(blob_id) = &source.blob {
                let blob_index = self
                    .blob_index
                    .get(blob_id)
                    .copied()
                    .ok_or(EvidenceError::MissingReference { kind: "blob" })?;
                let blob = self
                    .blobs
                    .get(blob_index)
                    .ok_or(EvidenceError::MissingReference { kind: "blob" })?;
                if source.id != *blob_id
                    || u64::try_from(blob.bytes.len()).ok() != Some(source.length)
                {
                    return Err(EvidenceError::SourceMetadataConflict);
                }
                referenced_blobs.insert(blob_index)?;
            }
        }
        Ok(())
    }

    fn validate_nodes(
        &self,
        referenced_blobs: &mut validation::BlobReferences,
        check_count: bool,
    ) -> Result<usize, EvidenceError> {
        let mut total_details = 0_usize;
        let mut total_ranges = 0_usize;
        for (index, node) in self.nodes.iter().enumerate() {
            let expected_id = u64::try_from(index)
                .ok()
                .and_then(|count| count.checked_add(1))
                .ok_or(EvidenceError::InvalidNodeId)?;
            if node.id != expected_id {
                return Err(EvidenceError::InvalidNodeId);
            }
            validate_text(&node.kind, MAX_NODE_KIND_BYTES, "node kind")?;
            if let Some(blob_id) = &node.blob {
                let blob_index = self
                    .blob_index
                    .get(blob_id)
                    .copied()
                    .ok_or(EvidenceError::MissingReference { kind: "blob" })?;
                referenced_blobs.insert(blob_index)?;
            }
            validate_range_count(&node.kind, &node.details, node.ranges.len())?;
            if node.kind == "http_body" && node.details.get("input_ranges_receipt").is_some() {
                self.validate_chunk_parent(node)?;
            }
            total_ranges = self.checked_range_total(total_ranges, &node.ranges)?;
            total_details =
                self.checked_details_total(total_details, encoded_details_length(&node.details)?)?;
        }
        if check_count && total_details != self.details_bytes {
            return Err(EvidenceError::InconsistentResourceCount {
                field: "details bytes",
            });
        }
        if total_ranges != self.range_count {
            return Err(EvidenceError::InconsistentResourceCount {
                field: "source ranges",
            });
        }
        Ok(total_details)
    }

    // Validate at the complete graph boundary. During insertion the body is
    // present briefly before its derivation edge is committed
    fn validate_chunk_parent(&self, body: &Node) -> Result<(), EvidenceError> {
        let details = &body.details;
        let invalid = EvidenceError::MissingReference {
            kind: "HTTP chunk receipt",
        };
        let message = details
            .get("input_ranges_receipt")
            .and_then(Value::as_u64)
            .and_then(|id| self.node(id))
            .filter(|message| {
                message.kind == "http_message_candidate"
                    && message.blob.is_some()
                    && message
                        .details
                        .get("representation")
                        .and_then(Value::as_str)
                        == Some("json_blob")
                    && message
                        .details
                        .pointer("/framing/kind")
                        .and_then(Value::as_str)
                        == Some("chunked")
                    && message.details.get("status") == details.get("status")
                    && message.details.get("chunk_count") == details.get("input_range_count")
                    && details
                        .get("input_range_count")
                        .and_then(Value::as_u64)
                        .is_some_and(|count| count > 1)
                    && details.get("input_ranges_pointer").and_then(Value::as_str)
                        == Some("/body/chunks")
            })
            .ok_or(EvidenceError::MissingReference {
                kind: "HTTP chunk receipt",
            })?;
        let status = if details.get("status").and_then(Value::as_str) == Some("complete")
            && details.get("framing_complete").and_then(Value::as_bool) == Some(true)
        {
            EvidenceStatus::ConstraintSatisfied
        } else {
            EvidenceStatus::Unresolved
        };
        if !self.has_edge(message.id, body.id, "derived_from", status)? {
            return Err(invalid);
        }
        Ok(())
    }

    fn validate_edges(&self) -> Result<(), EvidenceError> {
        for page in self.edge_pages(0, None) {
            for edge in page.map_err(|_| EvidenceError::RelationshipStorage)?.iter() {
                if !self.has_node(edge.from) || !self.has_node(edge.to) {
                    return Err(EvidenceError::MissingReference { kind: "node" });
                }
                validate_text(&edge.relation, MAX_RELATION_BYTES, "edge relation")?;
                validate_text(&edge.reason, MAX_REASON_BYTES, "edge reason")?;
            }
        }
        Ok(())
    }
}

pub(in crate::evidence) fn validate_source_fields(
    source: &super::Source,
) -> Result<(), EvidenceError> {
    validate_content_id(&source.id)?;
    validate_label(&source.label)?;
    validate_text(&source.kind, 64, "source kind")?;
    if source.aliases.len() > MAX_SOURCE_ALIASES {
        return Err(EvidenceError::QuotaExceeded {
            field: "source aliases or identities",
            maximum: MAX_SOURCE_ALIASES,
        });
    }
    for (alias_index, alias) in source.aliases.iter().enumerate() {
        validate_label(alias)?;
        if alias == &source.label
            || source
                .aliases
                .iter()
                .take(alias_index)
                .any(|previous| previous == alias)
        {
            return Err(EvidenceError::InvalidText {
                field: "duplicate source alias",
            });
        }
    }
    Ok(())
}

pub(in crate::evidence) fn validate_extent(
    range: &SourceRange,
    source_length: u64,
) -> Result<(), EvidenceError> {
    if range.length == 0
        || range.packet == Some(0)
        || range
            .offset
            .checked_add(range.length)
            .is_none_or(|end| end > source_length)
    {
        return Err(EvidenceError::InvalidSourceRange);
    }
    Ok(())
}

pub(in crate::evidence) fn validate_content_id(id: &str) -> Result<(), EvidenceError> {
    let digest = id
        .strip_prefix("sha256:")
        .ok_or(EvidenceError::InvalidDigest)?;
    if crate::hashing::is_sha256_digest(digest) {
        Ok(())
    } else {
        Err(EvidenceError::InvalidDigest)
    }
}

pub(in crate::evidence) fn validate_label(label: &str) -> Result<(), EvidenceError> {
    validate_text(label, MAX_SOURCE_LABEL_BYTES, "source label")?;
    if matches!(label, "." | "..") || label.contains('/') || label.contains('\\') {
        return Err(EvidenceError::InvalidText {
            field: "source basename",
        });
    }
    Ok(())
}

pub(in crate::evidence) fn validate_import_source_label(
    label: &str,
    kind: &str,
) -> Result<(), EvidenceError> {
    validate_label(label)?;
    validate_text(kind, 64, "source kind")
}

pub(in crate::evidence) fn validate_text(
    value: &str,
    maximum: usize,
    field: &'static str,
) -> Result<(), EvidenceError> {
    if value.is_empty() || value.len() > maximum || value.chars().any(char::is_control) {
        return Err(EvidenceError::InvalidText { field });
    }
    Ok(())
}

pub(in crate::evidence) fn encoded_details_length(details: &Value) -> Result<usize, EvidenceError> {
    let mut writer = CountWriter::new(MAX_NODE_DETAILS_BYTES);
    if serde_json::to_writer(&mut writer, details).is_err() {
        if writer.exceeded() {
            return Err(EvidenceError::NodeDetailsTooLarge {
                length: MAX_NODE_DETAILS_BYTES.saturating_add(1),
                maximum: MAX_NODE_DETAILS_BYTES,
            });
        }
        return Err(EvidenceError::InvalidJson);
    }
    Ok(writer.written())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn validate_reports_inconsistent_details_bytes_instead_of_too_large()
    -> Result<(), EvidenceError> {
        let mut case = Case::new();
        case.add_node("observation", None, Vec::new(), json!({"a": 1}))?;
        case.details_bytes = 0;
        assert!(matches!(
            case.validate(),
            Err(EvidenceError::InconsistentResourceCount {
                field: "details bytes"
            })
        ));
        Ok(())
    }
}
