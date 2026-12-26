//! Snapshot graph stream reader and Case assembly

use super::super::super::super::model::{Blob, Edge, Node, Source};
use super::super::super::{
    Case, EvidenceError, MAX_LIMITATION_BYTES, memory, validate_content_id, validate_text,
};
use super::super::{
    CaseSnapshotLimits, CaseSnapshotUsage,
    format::{
        RawLimitation, RawNode, RawSnapshotRecord, SNAPSHOT_BUFFER_CAPACITY, SnapshotBlob,
        SnapshotHeader,
    },
    io::{CountingReader, case_too_large, read_error},
};
use super::framing::{
    NodeReadAccounting, SnapshotLine, adjust_snapshot_buffers, decode_raw_record,
    ensure_reader_eof, preflight_edge, preflight_source, read_record_line,
    reserve_snapshot_buffers, validate_header,
};
use crate::job::MemoryBudget;
use flate2::bufread::GzDecoder;
use std::io::{BufRead, BufReader, Read};

impl Case {
    /// Read an exact Case snapshot and report measured storage usage from the same pass
    ///
    /// The supplied decoded-byte bound is independent of the compressed package bound and is
    /// applied before blob allocations or owned graph records are created.
    ///
    /// # Errors
    /// Returns an error for malformed or oversized snapshots, invalid Case data, or I/O failure
    pub fn from_snapshot<G, B>(
        graph: G,
        blob_pack: B,
        limits: CaseSnapshotLimits,
    ) -> Result<(Self, CaseSnapshotUsage), EvidenceError>
    where
        G: Read,
        B: Read,
    {
        Self::from_snapshot_inner(graph, blob_pack, limits, None)
    }

    /// Restore a snapshot while charging the retained Case to one shared budget
    ///
    /// Reader and record buffers are charged while live. The caller must separately account
    /// for JSON decoding scratch and allocations inside the compression library
    ///
    /// # Errors
    /// Returns an admission error, invalid snapshot, allocation, or I/O failure
    pub fn from_snapshot_with_memory<G, B>(
        graph: G,
        blob_pack: B,
        limits: CaseSnapshotLimits,
        budget: &MemoryBudget,
    ) -> Result<(Self, CaseSnapshotUsage), EvidenceError>
    where
        G: Read,
        B: Read,
    {
        Self::from_snapshot_inner(graph, blob_pack, limits, Some(budget))
    }

    fn from_snapshot_inner<G, B>(
        graph: G,
        blob_pack: B,
        limits: CaseSnapshotLimits,
        budget: Option<&MemoryBudget>,
    ) -> Result<(Self, CaseSnapshotUsage), EvidenceError>
    where
        G: Read,
        B: Read,
    {
        let mut buffers = reserve_snapshot_buffers(budget)?;
        let mut compressed_graph = BufReader::with_capacity(
            SNAPSHOT_BUFFER_CAPACITY,
            CountingReader::new(
                graph,
                limits.maximum_storage_bytes,
                limits.maximum_storage_bytes.saturating_add(1),
                limits.maximum_storage_bytes,
            ),
        );
        let compressed_capacity = compressed_graph.capacity();
        adjust_snapshot_buffers(&mut buffers, compressed_capacity, SNAPSHOT_BUFFER_CAPACITY)?;
        let (case, graph_storage_limit, graph_decoded_bytes, blob_pack_bytes) = {
            let mut reader = SnapshotGraphReader::new(
                &mut compressed_graph,
                limits.maximum_decoded_bytes,
                budget,
            );
            adjust_snapshot_buffers(&mut buffers, compressed_capacity, reader.reader.capacity())?;
            let header = reader.read_header()?;
            let counts = validate_header(&header, limits)?;
            let blob_pack_bytes = header.blob_pack_bytes;
            let graph_storage_limit = limits.maximum_storage_bytes - header.blob_pack_bytes;
            let graph_decoded_limit = limits.maximum_decoded_bytes - header.blob_pack_bytes;
            reader.set_limits(
                graph_decoded_limit,
                graph_storage_limit,
                limits.maximum_storage_bytes,
            )?;

            let mut case = if let Some(budget) = budget {
                Self::with_memory_budget(budget)?
            } else {
                Self::new()
            };
            case.schema_version = header.schema_version;
            case.collection_complete = header.collection_complete;
            case.resource_limits = header.resource_limits;
            reader.read_sources(&mut case, counts.sources)?;
            reader.read_blobs(&mut case, blob_pack, counts.blobs, &header, limits)?;
            // Node references can resolve only after both content indexes are available
            if case.memory.is_none() {
                case.rebuild_indexes()?;
            }
            reader.read_nodes(&mut case, counts.nodes)?;
            reader.read_edges(&mut case, counts.edges)?;
            reader.read_limitations(&mut case, counts.limitations)?;
            let decoded_bytes = reader.finish()?;
            if decoded_bytes > graph_decoded_limit {
                return Err(case_too_large(decoded_bytes, graph_decoded_limit));
            }
            (case, graph_storage_limit, decoded_bytes, blob_pack_bytes)
        };

        if !compressed_graph
            .fill_buf()
            .map_err(|error| read_error(&error))?
            .is_empty()
        {
            return Err(EvidenceError::InvalidJson);
        }
        let graph_bytes = compressed_graph.get_ref().read_bytes;
        if graph_bytes > graph_storage_limit {
            return Err(case_too_large(
                limits.maximum_storage_bytes.saturating_add(1),
                limits.maximum_storage_bytes,
            ));
        }
        // Check blob digests once after the entire restored graph is available
        case.validate()?;
        Ok((
            case,
            CaseSnapshotUsage {
                graph_bytes,
                graph_decoded_bytes,
                blob_pack_bytes,
            },
        ))
    }
}

struct SnapshotGraphReader<'a, G: Read> {
    reader: BufReader<GzDecoder<&'a mut BufReader<CountingReader<G>>>>,
    decoded_bytes: u64,
    maximum_decoded_bytes: u64,
    budget: Option<&'a MemoryBudget>,
}

impl<'a, G: Read> SnapshotGraphReader<'a, G> {
    fn new(
        compressed_graph: &'a mut BufReader<CountingReader<G>>,
        maximum_decoded_bytes: u64,
        budget: Option<&'a MemoryBudget>,
    ) -> Self {
        Self {
            reader: BufReader::with_capacity(
                SNAPSHOT_BUFFER_CAPACITY,
                GzDecoder::new(compressed_graph),
            ),
            decoded_bytes: 0,
            maximum_decoded_bytes,
            budget,
        }
    }

    fn read_header(&mut self) -> Result<SnapshotHeader, EvidenceError> {
        let line = self.required_record()?;
        match decode_raw_record(line.as_ref())? {
            RawSnapshotRecord::Header(raw) => {
                serde_json::from_str(raw.get()).map_err(|_| EvidenceError::InvalidJson)
            }
            _ => Err(EvidenceError::InvalidJson),
        }
    }

    fn set_limits(
        &mut self,
        maximum_decoded_bytes: u64,
        maximum_graph_storage_bytes: u64,
        maximum_total_storage_bytes: u64,
    ) -> Result<(), EvidenceError> {
        self.maximum_decoded_bytes = maximum_decoded_bytes;
        let graph_input = &mut **self.reader.get_mut().get_mut();
        // CountingReader already accounts for buffered bytes, so set the exact storage ceiling
        if graph_input
            .get_mut()
            .set_maximum(maximum_graph_storage_bytes)
        {
            return Ok(());
        }
        Err(case_too_large(
            maximum_total_storage_bytes.saturating_add(1),
            maximum_total_storage_bytes,
        ))
    }

    fn next_line(&mut self) -> Result<Option<SnapshotLine>, EvidenceError> {
        read_record_line(
            &mut self.reader,
            &mut self.decoded_bytes,
            self.maximum_decoded_bytes,
            self.budget,
        )
    }

    fn required_record(&mut self) -> Result<SnapshotLine, EvidenceError> {
        self.next_line()?.ok_or(EvidenceError::InvalidJson)
    }

    fn read_sources(&mut self, case: &mut Case, count: usize) -> Result<(), EvidenceError> {
        for _ in 0..count {
            let line = self.required_record()?;
            let RawSnapshotRecord::Source(raw) = decode_raw_record(line.as_ref())? else {
                return Err(EvidenceError::InvalidJson);
            };
            preflight_source(raw)?;
            let source = serde_json::from_str::<Source>(raw.get())
                .map_err(|_| EvidenceError::InvalidJson)?;
            if case.memory.is_some() {
                memory::grow_vec(&mut case.memory, &mut case.sources)?;
                memory::grow_map(&mut case.memory, &mut case.source_index)?;
                let payload = memory::source_payload(&source)?
                    .checked_add(source.id.len())
                    .ok_or(EvidenceError::ArithmeticOverflow {
                        field: "Case memory bytes",
                    })?;
                if let Some(memory) = &mut case.memory {
                    memory.reserve_graph(payload)?;
                }
                let key = source.id.clone();
                if let Some(memory) = &mut case.memory {
                    memory.reserve_graph(key.capacity() - source.id.len())?;
                }
                let index = case.sources.len();
                if case.source_index.insert(key, index).is_some() {
                    return Err(EvidenceError::HashMismatch);
                }
                case.sources.push(source);
                continue;
            }
            case.sources
                .try_reserve(1)
                .map_err(|_| EvidenceError::AllocationFailed {
                    field: "snapshot sources",
                })?;
            case.sources.push(source);
        }
        Ok(())
    }

    fn read_blobs<B: Read>(
        &mut self,
        case: &mut Case,
        blob_pack: B,
        count: usize,
        header: &SnapshotHeader,
        limits: CaseSnapshotLimits,
    ) -> Result<(), EvidenceError> {
        let mut pack_reader = CountingReader::new(
            blob_pack,
            header.blob_pack_bytes,
            header.blob_pack_bytes.saturating_add(1),
            header.blob_pack_bytes,
        );
        let mut pack_offset = 0_u64;
        for _ in 0..count {
            let line = self.required_record()?;
            let RawSnapshotRecord::Blob(raw) = decode_raw_record(line.as_ref())? else {
                return Err(EvidenceError::InvalidJson);
            };
            let descriptor = serde_json::from_str::<SnapshotBlob>(raw.get())
                .map_err(|_| EvidenceError::InvalidJson)?;
            validate_content_id(&descriptor.id)?;
            // Contiguous ranges prevent bytes from being skipped or assigned twice
            if descriptor.offset != pack_offset {
                return Err(EvidenceError::InvalidJson);
            }
            let next_offset = pack_offset.checked_add(descriptor.length).ok_or(
                EvidenceError::ArithmeticOverflow {
                    field: "snapshot blob offset",
                },
            )?;
            if next_offset > header.blob_pack_bytes {
                return Err(EvidenceError::InvalidJson);
            }
            let length =
                usize::try_from(descriptor.length).map_err(|_| EvidenceError::QuotaExceeded {
                    field: "snapshot blob bytes",
                    maximum: usize::try_from(limits.maximum_decoded_bytes).unwrap_or(usize::MAX),
                })?;
            let next_blob_total =
                case.blob_bytes
                    .checked_add(length)
                    .ok_or(EvidenceError::ArithmeticOverflow {
                        field: "snapshot blob bytes",
                    })?;
            read_snapshot_blob(
                case,
                &mut pack_reader,
                descriptor.id,
                length,
                next_blob_total,
            )?;
            pack_offset = next_offset;
        }
        if pack_offset != header.blob_pack_bytes {
            return Err(EvidenceError::InvalidJson);
        }
        ensure_reader_eof(&mut pack_reader)?;
        if pack_reader.read_bytes != header.blob_pack_bytes {
            return Err(EvidenceError::InvalidJson);
        }
        Ok(())
    }

    fn read_nodes(&mut self, case: &mut Case, count: usize) -> Result<(), EvidenceError> {
        let mut accounting = NodeReadAccounting::default();
        for index in 0..count {
            let line = self.required_record()?;
            let RawSnapshotRecord::Node(raw) = decode_raw_record(line.as_ref())? else {
                return Err(EvidenceError::InvalidJson);
            };
            let preflight = serde_json::from_str::<RawNode>(raw.get())
                .map_err(|_| EvidenceError::InvalidJson)?;
            accounting.observe(&preflight, index)?;
            let node =
                serde_json::from_str::<Node>(raw.get()).map_err(|_| EvidenceError::InvalidJson)?;
            let plan = case.plan_node(
                &node.kind,
                node.blob.as_deref(),
                None,
                &node.ranges,
                &node.details,
            )?;
            if plan.id != node.id {
                return Err(EvidenceError::InvalidNodeId);
            }
            if case.memory.is_some() {
                case.admit_node_memory(
                    &node.kind,
                    node.blob.as_deref(),
                    &node.ranges,
                    node.ranges.capacity(),
                    &node.details,
                )?;
            } else {
                case.nodes
                    .try_reserve(1)
                    .map_err(|_| EvidenceError::AllocationFailed {
                        field: "snapshot nodes",
                    })?;
            }
            case.commit_owned_node(node.kind, node.blob, node.ranges, node.details, plan);
        }
        Ok(())
    }

    fn read_edges(&mut self, case: &mut Case, count: usize) -> Result<(), EvidenceError> {
        for _ in 0..count {
            let line = self.required_record()?;
            let RawSnapshotRecord::Edge(raw) = decode_raw_record(line.as_ref())? else {
                return Err(EvidenceError::InvalidJson);
            };
            preflight_edge(raw)?;
            let edge =
                serde_json::from_str::<Edge>(raw.get()).map_err(|_| EvidenceError::InvalidJson)?;
            if case.memory.is_none() {
                case.edges
                    .try_reserve(1)
                    .map_err(|_| EvidenceError::AllocationFailed {
                        field: "snapshot edges",
                    })?;
            }
            case.add_edge(edge)?;
        }
        Ok(())
    }

    fn read_limitations(&mut self, case: &mut Case, count: usize) -> Result<(), EvidenceError> {
        for _ in 0..count {
            let line = self.required_record()?;
            let RawSnapshotRecord::Limitation(raw) = decode_raw_record(line.as_ref())? else {
                return Err(EvidenceError::InvalidJson);
            };
            let RawLimitation(limitation) = serde_json::from_str::<RawLimitation>(raw.get())
                .map_err(|_| EvidenceError::InvalidJson)?;
            validate_text(limitation.as_ref(), MAX_LIMITATION_BYTES, "limitation")?;
            if case.memory.is_some() {
                memory::grow_vec(&mut case.memory, &mut case.limitations)?;
                if let Some(memory) = &mut case.memory {
                    memory.reserve_graph(limitation.len())?;
                }
                let value = limitation.into_owned();
                if let Some(memory) = &mut case.memory {
                    memory.reserve_graph(value.capacity() - value.len())?;
                }
                case.limitations.push(value);
                continue;
            }
            case.limitations
                .try_reserve(1)
                .map_err(|_| EvidenceError::AllocationFailed {
                    field: "snapshot limitations",
                })?;
            case.limitations.push(limitation.into_owned());
        }
        Ok(())
    }

    fn finish(mut self) -> Result<u64, EvidenceError> {
        if self.next_line()?.is_some() {
            return Err(EvidenceError::InvalidJson);
        }
        let decoded_bytes = self.decoded_bytes;
        drop(self.reader.into_inner());
        Ok(decoded_bytes)
    }
}

fn read_snapshot_blob(
    case: &mut Case,
    reader: &mut impl Read,
    id: String,
    length: usize,
    next_total: usize,
) -> Result<(), EvidenceError> {
    if case.memory.is_some() {
        case.prepare_blob_graph()?;
        case.reserve_blob_graph(&id)?;
        if let Some(memory) = &mut case.memory {
            memory.reserve_graph(id.capacity() - id.len())?;
        }
        case.reserve_blob_memory(length)?;
    } else {
        case.blobs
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
    if case.memory.is_some() {
        case.reserve_blob_memory(bytes.capacity() - length)?;
    }
    bytes.resize(length, 0);
    reader
        .read_exact(&mut bytes)
        .map_err(|_| EvidenceError::InvalidJson)?;
    if case.memory.is_some() {
        if case.blob_index.contains_key(&id) {
            return Err(EvidenceError::HashMismatch);
        }
        case.commit_blob(id, bytes, next_total);
    } else {
        case.blobs.push(Blob { id, bytes });
        case.blob_bytes = next_total;
    }
    Ok(())
}
