//! Snapshot header validation, preflight checks, and bounded record-line framing

use super::super::super::super::{FLOW_SELECTION_KIND, receipt_verification};
use super::super::super::{
    EvidenceError, MAX_BLOBS, MAX_EDGES, MAX_LIMITATIONS, MAX_LOGICAL_EDGES,
    MAX_NODE_DETAILS_BYTES, MAX_NODE_KIND_BYTES, MAX_NODES, MAX_REASON_BYTES, MAX_RELATION_BYTES,
    MAX_SOURCES, MAX_TOTAL_DETAILS_BYTES, MAX_TOTAL_SOURCE_RANGES, SCHEMA_VERSION, memory,
    validate_content_id, validate_import_source_label, validate_label, validate_text,
};
use super::super::{
    CaseSnapshotLimits,
    format::{
        GROUPED_SNAPSHOT_VERSION, MAX_SNAPSHOT_RECORD_BYTES, RangeCount, RawEdge, RawNode,
        RawSnapshotRecord, RawSource, SNAPSHOT_BUFFER_CAPACITY, SNAPSHOT_FORMAT_VERSION,
        SnapshotHeader,
    },
    io::{case_too_large, read_error},
};
use crate::job::{MemoryBudget, MemoryClass, MemoryLease};
use serde_json::value::RawValue;
use std::io::{BufRead, Read};

pub(super) fn reserve_snapshot_buffers(
    budget: Option<&MemoryBudget>,
) -> Result<Option<MemoryLease>, EvidenceError> {
    // Both buffered readers live until the complete graph has been decoded
    let bytes = u64::try_from(SNAPSHOT_BUFFER_CAPACITY * 2).map_err(|_| {
        EvidenceError::ArithmeticOverflow {
            field: "snapshot reader buffers",
        }
    })?;
    budget
        .map(|budget| budget.try_reserve(MemoryClass::Cache, bytes))
        .transpose()
        .map_err(EvidenceError::Memory)
}

pub(super) fn adjust_snapshot_buffers(
    memory: &mut Option<MemoryLease>,
    first: usize,
    second: usize,
) -> Result<(), EvidenceError> {
    let Some(memory) = memory else {
        return Ok(());
    };
    let bytes = first
        .checked_add(second)
        .and_then(|bytes| u64::try_from(bytes).ok())
        .ok_or(EvidenceError::ArithmeticOverflow {
            field: "snapshot reader buffers",
        })?;
    memory.try_resize(bytes).map_err(EvidenceError::Memory)
}

#[derive(Default)]
pub(super) struct NodeReadAccounting {
    ranges: usize,
    detail_bytes: usize,
}

impl NodeReadAccounting {
    pub(super) fn observe(
        &mut self,
        node: &RawNode<'_>,
        index: usize,
    ) -> Result<(), EvidenceError> {
        let expected_id = u64::try_from(index)
            .ok()
            .and_then(|value| value.checked_add(1))
            .ok_or(EvidenceError::InvalidNodeId)?;
        if node.id != expected_id {
            return Err(EvidenceError::InvalidNodeId);
        }
        validate_text(node.kind.as_ref(), MAX_NODE_KIND_BYTES, "node kind")?;
        if let Some(blob_id) = node.blob.as_ref() {
            validate_content_id(blob_id.as_ref())?;
        }
        let RangeCount(ranges) =
            serde_json::from_str(node.ranges.get()).map_err(|_| EvidenceError::InvalidJson)?;
        self.ranges = self
            .ranges
            .checked_add(ranges)
            .ok_or(EvidenceError::ArithmeticOverflow {
                field: "snapshot source ranges",
            })?;
        if self.ranges > MAX_TOTAL_SOURCE_RANGES {
            return Err(EvidenceError::QuotaExceeded {
                field: "source ranges",
                maximum: MAX_TOTAL_SOURCE_RANGES,
            });
        }
        let raw_details_bytes = node.details.get().len();
        if raw_details_bytes > MAX_NODE_DETAILS_BYTES {
            return Err(EvidenceError::NodeDetailsTooLarge {
                length: raw_details_bytes,
                maximum: MAX_NODE_DETAILS_BYTES,
            });
        }
        self.detail_bytes = self.detail_bytes.checked_add(raw_details_bytes).ok_or(
            EvidenceError::TotalDetailsTooLarge {
                length: usize::MAX,
                maximum: MAX_TOTAL_DETAILS_BYTES,
            },
        )?;
        if self.detail_bytes > MAX_TOTAL_DETAILS_BYTES {
            return Err(EvidenceError::TotalDetailsTooLarge {
                length: self.detail_bytes,
                maximum: MAX_TOTAL_DETAILS_BYTES,
            });
        }
        if node.kind.as_ref() == FLOW_SELECTION_KIND
            && !receipt_verification::raw_flow_selection_details_are_valid(node.details)
        {
            return Err(EvidenceError::InvalidJson);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(super) struct SnapshotCounts {
    pub(super) sources: usize,
    pub(super) blobs: usize,
    pub(super) nodes: usize,
    pub(super) edges: usize,
    pub(super) limitations: usize,
}

pub(super) fn validate_header(
    header: &SnapshotHeader,
    limits: CaseSnapshotLimits,
) -> Result<SnapshotCounts, EvidenceError> {
    let edge_limit = match header.format_version {
        SNAPSHOT_FORMAT_VERSION => MAX_EDGES,
        GROUPED_SNAPSHOT_VERSION => MAX_LOGICAL_EDGES,
        _ => return Err(EvidenceError::InvalidJson),
    };
    if header.schema_version != SCHEMA_VERSION {
        return Err(EvidenceError::UnsupportedSchema {
            found: header.schema_version,
            expected: SCHEMA_VERSION,
        });
    }
    if header.resource_limits.blob_bytes == Some(0) {
        return Err(EvidenceError::InvalidResourceLimit {
            field: "blob bytes",
        });
    }
    let sources = checked_count(header.source_count, MAX_SOURCES, "sources")?;
    let blobs = checked_count(header.blob_count, MAX_BLOBS, "blobs")?;
    let nodes = checked_count(header.node_count, MAX_NODES, "nodes")?;
    let edges = checked_count(header.edge_count, edge_limit, "edges")?;
    let limitations = checked_count(header.limitation_count, MAX_LIMITATIONS, "limitations")?;
    if header.blob_pack_bytes > limits.maximum_storage_bytes {
        return Err(case_too_large(
            header.blob_pack_bytes,
            limits.maximum_storage_bytes,
        ));
    }
    if header.blob_pack_bytes > limits.maximum_decoded_bytes {
        return Err(case_too_large(
            header.blob_pack_bytes,
            limits.maximum_decoded_bytes,
        ));
    }
    if header
        .resource_limits
        .blob_bytes
        .is_some_and(|maximum| u64::try_from(maximum).unwrap_or(u64::MAX) < header.blob_pack_bytes)
    {
        return Err(EvidenceError::QuotaExceeded {
            field: "blob bytes",
            maximum: header.resource_limits.blob_bytes.unwrap_or(usize::MAX),
        });
    }
    Ok(SnapshotCounts {
        sources,
        blobs,
        nodes,
        edges,
        limitations,
    })
}

fn checked_count(value: u64, maximum: usize, field: &'static str) -> Result<usize, EvidenceError> {
    if value > u64::try_from(maximum).unwrap_or(u64::MAX) {
        return Err(EvidenceError::QuotaExceeded { field, maximum });
    }
    usize::try_from(value).map_err(|_| EvidenceError::QuotaExceeded { field, maximum })
}

pub(super) fn preflight_source(raw: &RawValue) -> Result<(), EvidenceError> {
    let source =
        serde_json::from_str::<RawSource>(raw.get()).map_err(|_| EvidenceError::InvalidJson)?;
    validate_content_id(source.id.as_ref())?;
    validate_import_source_label(source.label.as_ref(), source.kind.as_ref())?;
    for alias in source.aliases {
        validate_label(alias.as_ref())?;
    }
    if let Some(blob) = source.blob {
        validate_content_id(blob.as_ref())?;
    }
    Ok(())
}

pub(super) fn preflight_edge(raw: &RawValue) -> Result<(), EvidenceError> {
    let edge =
        serde_json::from_str::<RawEdge>(raw.get()).map_err(|_| EvidenceError::InvalidJson)?;
    validate_text(edge.relation.as_ref(), MAX_RELATION_BYTES, "relationship")?;
    validate_text(
        edge.reason.as_ref(),
        MAX_REASON_BYTES,
        "relationship reason",
    )?;
    Ok(())
}

pub(super) fn decode_raw_record(line: &[u8]) -> Result<RawSnapshotRecord<'_>, EvidenceError> {
    serde_json::from_slice(line).map_err(|_| EvidenceError::InvalidJson)
}

pub(super) struct SnapshotLine {
    bytes: Vec<u8>,
    _memory: Option<MemoryLease>,
}

impl AsRef<[u8]> for SnapshotLine {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

pub(super) fn read_record_line<R: BufRead>(
    reader: &mut R,
    decoded_bytes: &mut u64,
    maximum_decoded_bytes: u64,
    budget: Option<&MemoryBudget>,
) -> Result<Option<SnapshotLine>, EvidenceError> {
    let mut line = Vec::new();
    let mut memory_lease = budget
        .map(|budget| budget.try_reserve(MemoryClass::Cache, 0))
        .transpose()
        .map_err(EvidenceError::Memory)?;
    loop {
        let available = reader.fill_buf().map_err(|error| read_error(&error))?;
        if available.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            return Err(EvidenceError::InvalidJson);
        }
        let part_length = available
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(available.len(), |position| position + 1);
        let next_decoded = decoded_bytes
            .checked_add(u64::try_from(part_length).map_err(|_| {
                EvidenceError::ArithmeticOverflow {
                    field: "snapshot graph bytes",
                }
            })?)
            .ok_or(EvidenceError::ArithmeticOverflow {
                field: "snapshot graph bytes",
            })?;
        if next_decoded > maximum_decoded_bytes {
            return Err(case_too_large(next_decoded, maximum_decoded_bytes));
        }
        let last_index = part_length
            .checked_sub(1)
            .ok_or(EvidenceError::InvalidJson)?;
        let complete = available.get(last_index).copied() == Some(b'\n');
        let line_part_length = part_length - usize::from(complete);
        let next_line_length =
            line.len()
                .checked_add(line_part_length)
                .ok_or(EvidenceError::ArithmeticOverflow {
                    field: "snapshot graph record",
                })?;
        if next_line_length > MAX_SNAPSHOT_RECORD_BYTES {
            return Err(case_too_large(
                u64::try_from(next_line_length).unwrap_or(u64::MAX),
                u64::try_from(MAX_SNAPSHOT_RECORD_BYTES).unwrap_or(u64::MAX),
            ));
        }
        if let Some(lease) = &mut memory_lease {
            memory::grow_vec_lease(lease, &mut line, next_line_length)?;
        } else {
            line.try_reserve(line_part_length)
                .map_err(|_| EvidenceError::AllocationFailed {
                    field: "snapshot graph record",
                })?;
        }
        let line_part = available
            .get(..line_part_length)
            .ok_or(EvidenceError::InvalidJson)?;
        line.extend_from_slice(line_part);
        reader.consume(part_length);
        *decoded_bytes = next_decoded;
        if complete {
            return Ok(Some(SnapshotLine {
                bytes: line,
                _memory: memory_lease,
            }));
        }
    }
}

pub(super) fn ensure_reader_eof<R: Read>(reader: &mut R) -> Result<(), EvidenceError> {
    let mut extra = [0_u8; 1];
    match reader.read(&mut extra) {
        Ok(0) => Ok(()),
        _ => Err(EvidenceError::InvalidJson),
    }
}
