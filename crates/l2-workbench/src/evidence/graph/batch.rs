//! Atomic registration of graph sections and immutable origin bindings

use super::{CHUNK, Io, Seal, invalid, links};
use crate::evidence::{
    Blob, Case, Edge, EvidenceStatus, MAX_LIMITATION_BYTES, MAX_NODE_KIND_BYTES, Node, Source,
    case::{
        encoded_details_length, validate_extent, validate_range_count, validate_source_fields,
        validate_text,
    },
};
use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    io::{Read, Result},
};

fn chunk_buffer(length: u64) -> Result<Vec<u8>> {
    let wanted = usize::try_from(length.min(CHUNK as u64)).io()?;
    let mut data = Vec::new();
    data.try_reserve_exact(wanted).io()?;
    data.resize(wanted, 0);
    Ok(data)
}

/// An append transaction scoped to a single writer and graph
pub struct GraphBatch<'a> {
    db: &'a Connection,
    seal: Seal,
    initial_blobs: u64,
    failed: bool,
}

impl<'a> GraphBatch<'a> {
    pub(super) fn new(db: &'a Connection) -> Result<Self> {
        let seal = Seal::load(db)?;
        Ok(Self {
            db,
            initial_blobs: seal.blobs.count,
            seal,
            failed: false,
        })
    }

    pub(super) fn finish(self) -> Result<()> {
        if self.failed {
            return Err(invalid("failed graph batch"));
        }
        check_blob_references(self.db, self.initial_blobs)?;
        self.seal.save(self.db)
    }

    fn apply(&mut self, change: impl FnOnce(&mut Self) -> Result<()>) -> Result<()> {
        // A failed append can already have staged rows. The caller cannot
        // suppress the failure and accidentally seal those partial changes
        if self.failed {
            return Err(invalid("failed graph batch"));
        }
        self.failed = true;
        change(self)?;
        self.failed = false;
        Ok(())
    }

    /// Import a validated Case into an empty graph while preserving all IDs
    ///
    /// # Errors
    /// Rejects invalid Cases, prior graph contents and storage failures
    pub fn append_case(&mut self, case: &Case) -> Result<()> {
        self.apply(|batch| {
            if batch.seal != Seal::default() {
                return Err(invalid("graph already contains evidence"));
            }
            case.validate().io()?;
            batch.seal.incomplete = !case.collection_complete();
            batch.seal.blob_limit = case.blob_byte_limit();
            // The immutable Case has already authenticated every blob. Feed borrowed
            // windows directly to the same chunk sink as streamed acquisitions
            for blob in case.blobs() {
                batch.store_blob(&blob.id, blob.bytes.len() as u64, |write| {
                    for chunk in blob.bytes.chunks(CHUNK) {
                        write(chunk)?;
                    }
                    Ok(())
                })?;
            }
            super::payloads::store(batch.db, &mut batch.seal, case)?;
            for source in case.sources() {
                batch.store_source(source)?;
            }
            for node in case.nodes() {
                batch.store_node(node)?;
            }
            for page in case.edge_pages(0, None) {
                links::import(batch.db, &mut batch.seal.edges, &page?)?;
            }
            for reason in case.limitations() {
                batch.store_limitation(reason)?;
            }
            Ok(())
        })
    }

    /// Stage a new digest-checked blob, referenced by a node or source in this batch
    ///
    /// # Errors
    /// Rejects duplicate IDs, invalid digests, quota overruns and write failures
    pub fn add_blob(&mut self, blob: &Blob) -> Result<()> {
        self.add_blob_reader(&blob.id, blob.bytes.len() as u64, blob.bytes.as_slice())
    }

    /// Stage a bounded stream directly into the graph, using at most one 64 KiB chunk
    ///
    /// Supply an exact stream ending at the declared length. The blob must be
    /// referenced in this transaction. No chunk is visible until the digest matches
    ///
    /// # Errors
    /// Rejects malformed identifiers, short or trailing input, digest mismatch,
    /// duplicate blobs, quota overruns and I/O errors
    pub fn add_blob_reader(&mut self, id: &str, length: u64, mut input: impl Read) -> Result<()> {
        self.apply(|batch| {
            let expected = id
                .strip_prefix("sha256:")
                .and_then(crate::parse_sha256_digest)
                .ok_or_else(|| invalid("invalid graph blob id"))?;
            let mut buffer = chunk_buffer(length)?;
            let mut hash = Sha256::new();
            batch.store_blob(id, length, |write| {
                let mut remaining = length;
                while remaining > 0 {
                    let count = usize::try_from(remaining.min(CHUNK as u64)).io()?;
                    let chunk = buffer
                        .get_mut(..count)
                        .ok_or_else(|| invalid("invalid graph buffer"))?;
                    input.read_exact(chunk)?;
                    hash.update(&*chunk);
                    write(chunk)?;
                    remaining -= count as u64;
                }
                if input.read(&mut [0])? != 0 {
                    return Err(invalid("graph blob has trailing bytes"));
                }
                Ok(())
            })?;
            if expected != <[u8; 32]>::from(hash.finalize()) {
                return Err(invalid("graph blob digest mismatch"));
            }
            Ok(())
        })
    }

    fn store_blob(
        &mut self,
        id: &str,
        length: u64,
        produce: impl FnOnce(&mut dyn FnMut(&[u8]) -> Result<()>) -> Result<()>,
    ) -> Result<()> {
        self.seal.blob(id, length)?;
        let ordinal = self.seal.blobs.count;
        self.db
            .prepare_cached("INSERT INTO blobs VALUES(?1,?2,?3)")
            .io()?
            .execute(params![ordinal, id, length])
            .io()?;
        let mut statement = self
            .db
            .prepare_cached("INSERT INTO chunks VALUES(?1,?2,?3,?4)")
            .io()?;
        let mut part = 0_u64;
        produce(&mut |chunk| {
            statement
                .execute(params![
                    ordinal,
                    part,
                    chunk,
                    Sha256::digest(chunk).as_slice()
                ])
                .io()?;
            part += 1;
            Ok(())
        })
    }

    /// Add an acquisition source, optionally referencing a retained blob
    ///
    /// # Errors
    /// Invalid metadata, duplicate identities, missing bytes or write failures
    pub fn add_source(&mut self, source: &Source) -> Result<()> {
        self.apply(|batch| {
            validate_source(batch.db, source)?;
            batch.store_source(source)
        })
    }

    fn store_source(&mut self, source: &Source) -> Result<()> {
        let body = serde_json::to_vec(source)?;
        self.seal.sources.push(&body)?;
        self.db
            .prepare_cached("INSERT INTO sources VALUES(?1,?2,?3,?4,?5)")
            .io()?
            .execute(params![
                self.seal.sources.count,
                source.id,
                source.length.to_be_bytes(),
                body,
                source.blob
            ])
            .io()?;
        Ok(())
    }

    /// Append the next node in one-based identity order
    ///
    /// # Errors
    /// Invalid references, ranges, identity or fields, or a storage failure
    pub fn add_node(&mut self, node: &Node) -> Result<()> {
        self.apply(|batch| {
            validate_node(batch.db, node, batch.seal.nodes.count)?;
            batch.store_node(node)
        })
    }

    fn store_node(&mut self, node: &Node) -> Result<()> {
        super::ranges::store(self.db, &mut self.seal.nodes, node)?;
        if !node.ranges.is_empty() {
            let mut insert = self
                .db
                .prepare_cached("INSERT INTO packets VALUES(?1,?2,?3)")
                .io()?;
            for (source, packet) in packets(node) {
                insert
                    .execute(params![source, packet.to_be_bytes(), node.id])
                    .io()?;
            }
        }
        Ok(())
    }

    /// Append a scalar relationship
    ///
    /// # Errors
    /// Invalid fields, missing endpoint or write failure
    pub fn add_edge(&mut self, edge: &Edge) -> Result<()> {
        self.add_origins(
            edge.from,
            &[edge.to],
            &edge.relation,
            edge.status,
            &edge.reason,
        )
    }

    /// Link one result to the supplied ordered inputs, including repeated origins
    ///
    /// # Errors
    /// Rejects empty lists, dangling origins, invalid descriptions and storage failures
    pub fn add_origins(
        &mut self,
        result: u64,
        inputs: &[u64],
        relation: &str,
        status: EvidenceStatus,
        reason: &str,
    ) -> Result<()> {
        self.apply(|batch| {
            links::bind(
                batch.db,
                &mut batch.seal.edges,
                result,
                false,
                inputs,
                (relation, status, reason),
            )
        })
    }

    /// Record an incomplete acquisition in the same transaction as the affected evidence
    ///
    /// # Errors
    /// Invalid reason or write failure
    pub fn mark_incomplete(&mut self, reason: &str) -> Result<()> {
        self.apply(|batch| {
            validate_text(reason, MAX_LIMITATION_BYTES, "limitation").io()?;
            batch.seal.incomplete = true;
            batch.store_limitation(reason)
        })
    }

    fn store_limitation(&mut self, reason: &str) -> Result<()> {
        self.seal.limitations.push(reason.as_bytes())?;
        self.db
            .prepare_cached("INSERT INTO limitations VALUES(?1,?2)")
            .io()?
            .execute(params![self.seal.limitations.count, reason])
            .io()?;
        Ok(())
    }
}

pub(super) fn validate_source(db: &Connection, source: &Source) -> Result<()> {
    validate_source_fields(source).io()?;
    if let Some(id) = &source.blob {
        let size: u64 = db
            .prepare_cached("SELECT size FROM blobs WHERE id=?1")
            .io()?
            .query_row([id], |row| row.get(0))
            .io()?;
        if *id != source.id || size != source.length {
            return Err(invalid("inconsistent graph source blob"));
        }
    }
    Ok(())
}

pub(super) fn validate_node(db: &Connection, node: &Node, previous: u64) -> Result<()> {
    if node.id.checked_sub(1) != Some(previous) {
        return Err(invalid("invalid graph node identity"));
    }
    validate_range_count(&node.kind, &node.details, node.ranges.len()).io()?;
    validate_text(&node.kind, MAX_NODE_KIND_BYTES, "node kind").io()?;
    encoded_details_length(&node.details).io()?;
    if !node.ranges.is_empty() {
        let mut statement = db
            .prepare_cached("SELECT length FROM sources WHERE id=?1")
            .io()?;
        for range in &node.ranges {
            let length: [u8; 8] = statement.query_row([&range.source], |r| r.get(0)).io()?;
            validate_extent(range, u64::from_be_bytes(length)).io()?;
        }
    }
    Ok(())
}

pub(super) fn packets(node: &Node) -> BTreeSet<(&str, u64)> {
    node.ranges
        .iter()
        .filter_map(|r| Some((r.source.as_str(), r.packet?)))
        .collect()
}

pub(super) fn check_blob_references(db: &Connection, after: u64) -> Result<()> {
    let orphan: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM blobs b WHERE b.ordinal>?1
        AND NOT EXISTS(SELECT 1 FROM nodes n WHERE n.blob=b.id)
        AND NOT EXISTS(SELECT 1 FROM sources s WHERE s.blob=b.id))",
            [after],
            |r| r.get(0),
        )
        .io()?;
    if orphan {
        return Err(invalid("unreferenced graph blob"));
    }
    Ok(())
}
