//! Fallible, keyset-paged views of a live Case or a committed disk generation

use super::{CHUNK, DiskGraph, Io, PAGE, PAGE_BYTES, batch, invalid, links};
use crate::evidence::{
    Case, Edge, MAX_LIMITATION_BYTES, Node, Source,
    case::{validate_content_id, validate_text},
};
use rusqlite::{Params, params};
use sha2::{Digest, Sha256};
use std::io::Result;

/// Which side of the directed relationship to select
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EdgeFilter {
    /// All relationships
    All,
    /// Only relationships leaving this node
    From(u64),
    /// Only relationships entering this node
    To(u64),
}

/// Stable one-based cursors. Start at zero and resume after the last row
/// returned. Only an empty page indicates exhaustion. The maximum request
/// is 1,024 records or one MiB of blob content
///
/// Call [`DiskGraph::verify`] before relying on a reopened database. The
/// bounded views check individual records without rescanning the entire graph
pub trait GraphRead {
    /// Read source identities, labels and aliases with their original ordinals
    ///
    /// # Errors
    /// Invalid page size, inconsistent source identity or storage failure
    fn source_page(&self, after: u64, limit: usize) -> Result<Vec<(u64, Source)>>;
    /// Read acquisition limitations in their original order, retaining duplicates
    ///
    /// # Errors
    /// Invalid page size, damaged record or storage failure
    fn limitation_page(&self, after: u64, limit: usize) -> Result<Vec<(u64, String)>>;
    /// Read observations in ascending identity order
    ///
    /// # Errors
    /// Invalid page limit, damaged record or storage failure
    fn node_page(&self, after: u64, limit: usize) -> Result<Vec<Node>>;
    /// Read the original ordinal and complete relationship, retaining duplicates
    ///
    /// # Errors
    /// Invalid page limit, damaged record or storage failure
    fn edge_page(&self, filter: EdgeFilter, after: u64, limit: usize) -> Result<Vec<(u64, Edge)>>;
    /// Select nodes with direct packet ranges once per node, preserving all its spans
    ///
    /// # Errors
    /// Invalid packet, source ID or page limit, damaged record or storage failure
    fn packet_page(&self, source: &str, packet: u64, after: u64, limit: usize)
    -> Result<Vec<Node>>;
    /// Inspect the declared blob length before requesting bounded windows
    ///
    /// # Errors
    /// Unknown content ID or storage failure
    fn blob_length(&self, id: &str) -> Result<u64>;
    /// Read an exact half-open range in the retained contents
    ///
    /// # Errors
    /// Invalid range or content ID, missing bytes, damaged chunk or storage failure
    fn blob_range(&self, id: &str, offset: u64, length: usize) -> Result<Vec<u8>>;
}

pub(super) fn check_limit(limit: usize) -> Result<()> {
    if !(1..=PAGE).contains(&limit) {
        return Err(invalid("invalid graph page size"));
    }
    Ok(())
}

fn check_packet(source: &str, packet: u64) -> Result<()> {
    validate_content_id(source).io()?;
    if packet == 0 {
        return Err(invalid("packet numbers start at one"));
    }
    Ok(())
}

fn range_end(start: u64, length: usize, size: u64) -> Result<u64> {
    if length > PAGE_BYTES {
        return Err(invalid("blob read exceeds one page"));
    }
    start
        .checked_add(length as u64)
        .filter(|end| *end <= size)
        .ok_or_else(|| invalid("blob interval exceeds retained bytes"))
}

fn collect_nodes(nodes: impl Iterator<Item = Result<Node>>) -> Result<Vec<Node>> {
    let mut result = Vec::new();
    let mut used = 0;
    for node in nodes {
        let node = node?;
        let bytes = node
            .owned_heap_bytes()
            .ok_or_else(|| invalid("node size overflow"))?;
        // The cursor advances by complete nodes. A validated HTTP provenance
        // list can exceed the usual page budget and must travel alone
        used += bytes;
        if !result.is_empty() && used > PAGE_BYTES {
            break;
        }
        result.try_reserve(1).io()?;
        result.push(node);
        if used >= PAGE_BYTES {
            break;
        }
    }
    Ok(result)
}

// A single source can have 256 aliases of up to 256 bytes each
const SOURCE_PAGE: usize = 8;

fn numbered<T: Clone>(records: &[T], after: u64, limit: usize) -> Vec<(u64, T)> {
    let start = usize::try_from(after).unwrap_or(usize::MAX);
    records
        .iter()
        .enumerate()
        .skip(start)
        .take(limit)
        .map(|(index, item)| (index as u64 + 1, item.clone()))
        .collect()
}

impl GraphRead for Case {
    fn source_page(&self, after: u64, limit: usize) -> Result<Vec<(u64, Source)>> {
        check_limit(limit)?;
        Ok(numbered(self.sources(), after, limit.min(SOURCE_PAGE)))
    }

    fn limitation_page(&self, after: u64, limit: usize) -> Result<Vec<(u64, String)>> {
        check_limit(limit)?;
        Ok(numbered(self.limitations(), after, limit))
    }

    fn node_page(&self, after: u64, limit: usize) -> Result<Vec<Node>> {
        check_limit(limit)?;
        let start = usize::try_from(after).unwrap_or(usize::MAX);
        collect_nodes(self.nodes().iter().skip(start).take(limit).cloned().map(Ok))
    }

    fn edge_page(&self, filter: EdgeFilter, after: u64, limit: usize) -> Result<Vec<(u64, Edge)>> {
        check_limit(limit)?;
        let start = usize::try_from(after).unwrap_or(usize::MAX);
        let mut selected = Vec::new();
        selected.try_reserve_exact(limit).io()?;
        let mut ordinal = after;
        for page in self.edge_pages(start.min(self.edge_count()), None) {
            for edge in page?.iter() {
                ordinal += 1;
                if match filter {
                    EdgeFilter::All => true,
                    EdgeFilter::From(id) => edge.from == id,
                    EdgeFilter::To(id) => edge.to == id,
                } {
                    selected.push((ordinal, Edge::from(edge)));
                    if selected.len() == limit {
                        return Ok(selected);
                    }
                }
            }
        }
        Ok(selected)
    }

    fn packet_page(
        &self,
        source: &str,
        packet: u64,
        after: u64,
        limit: usize,
    ) -> Result<Vec<Node>> {
        check_packet(source, packet)?;
        check_limit(limit)?;
        let start = usize::try_from(after).unwrap_or(usize::MAX);
        collect_nodes(
            self.nodes()
                .iter()
                .skip(start)
                .filter(|n| {
                    n.ranges
                        .iter()
                        .any(|r| r.source == source && r.packet == Some(packet))
                })
                .take(limit)
                .cloned()
                .map(Ok),
        )
    }

    fn blob_length(&self, id: &str) -> Result<u64> {
        self.blob(id)
            .map(|b| b.bytes.len() as u64)
            .ok_or_else(|| invalid("missing graph blob"))
    }

    fn blob_range(&self, id: &str, offset: u64, length: usize) -> Result<Vec<u8>> {
        let blob = self.blob(id).ok_or_else(|| invalid("missing graph blob"))?;
        let end = range_end(offset, length, blob.bytes.len() as u64)?;
        blob.bytes
            .get(usize::try_from(offset).io()?..usize::try_from(end).io()?)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| invalid("missing blob interval"))
    }
}

impl DiskGraph {
    fn nodes(&self, sql: &str, args: impl Params) -> Result<Vec<Node>> {
        let mut statement = self.db.prepare_cached(sql).io()?;
        // Borrow the encoded row only until its node has been decoded. A mapping
        // near the page ceiling must not require a second owned JSON buffer
        let rows = statement
            .query_map(args, |row| Ok(decode_node(&self.db, row)))
            .io()?;
        collect_nodes(rows.map(|row| row.io()?))
    }
}

fn decode_node(db: &rusqlite::Connection, row: &rusqlite::Row<'_>) -> Result<Node> {
    let bytes = row.get_ref(1).io()?.as_blob().io()?;
    let node = super::ranges::decode(db, bytes)?;
    if row.get::<_, u64>(0).io()? != node.id || row.get::<_, Option<String>>(2).io()? != node.blob {
        return Err(invalid("inconsistent graph node"));
    }
    Ok(node)
}

impl GraphRead for DiskGraph {
    fn source_page(&self, after: u64, limit: usize) -> Result<Vec<(u64, Source)>> {
        check_limit(limit)?;
        let mut statement = self
            .db
            .prepare_cached(
                "SELECT ordinal,id,length,body,blob FROM sources
             WHERE ordinal>?1 ORDER BY ordinal LIMIT ?2",
            )
            .io()?;
        let mut rows = statement
            .query(params![ordinal(after), limit.min(SOURCE_PAGE)])
            .io()?;
        let mut sources = Vec::new();
        while let Some(row) = rows.next().io()? {
            let bytes = row.get_ref(3).io()?.as_blob().io()?;
            let source: Source = serde_json::from_slice(bytes)?;
            batch::validate_source(&self.db, &source)?;
            if row.get::<_, String>(1).io()? != source.id
                || row.get::<_, [u8; 8]>(2).io()? != source.length.to_be_bytes()
                || row.get::<_, Option<String>>(4).io()? != source.blob
            {
                return Err(invalid("inconsistent graph source identity"));
            }
            sources.push((row.get(0).io()?, source));
        }
        Ok(sources)
    }

    fn limitation_page(&self, after: u64, limit: usize) -> Result<Vec<(u64, String)>> {
        check_limit(limit)?;
        let mut statement = self
            .db
            .prepare_cached(
                "SELECT ordinal,text FROM limitations WHERE ordinal>?1 ORDER BY ordinal LIMIT ?2",
            )
            .io()?;
        let mut rows = statement.query(params![ordinal(after), limit]).io()?;
        let mut records = Vec::new();
        records.try_reserve_exact(limit).io()?;
        while let Some(row) = rows.next().io()? {
            let reason: String = row.get(1).io()?;
            validate_text(&reason, MAX_LIMITATION_BYTES, "limitation").io()?;
            records.push((row.get(0).io()?, reason));
        }
        Ok(records)
    }

    fn node_page(&self, after: u64, limit: usize) -> Result<Vec<Node>> {
        check_limit(limit)?;
        self.nodes(
            "SELECT id,body,blob FROM nodes WHERE id>?1 ORDER BY id LIMIT ?2",
            params![ordinal(after), limit],
        )
    }

    fn edge_page(&self, filter: EdgeFilter, after: u64, limit: usize) -> Result<Vec<(u64, Edge)>> {
        links::page(&self.db, filter, ordinal(after), limit)
    }

    fn packet_page(
        &self,
        source: &str,
        packet: u64,
        after: u64,
        limit: usize,
    ) -> Result<Vec<Node>> {
        check_packet(source, packet)?;
        check_limit(limit)?;
        self.nodes(
            "SELECT n.id,n.body,n.blob FROM packets p JOIN nodes n ON p.node=n.id
            WHERE p.source=?1 AND p.packet=?2 AND p.node>?3 ORDER BY p.node LIMIT ?4",
            params![source, packet.to_be_bytes(), ordinal(after), limit],
        )
    }

    fn blob_length(&self, id: &str) -> Result<u64> {
        validate_content_id(id).io()?;
        self.db
            .prepare_cached("SELECT size FROM blobs WHERE id=?1")
            .io()?
            .query_row([id], |r| r.get(0))
            .io()
    }

    fn blob_range(&self, id: &str, offset: u64, length: usize) -> Result<Vec<u8>> {
        validate_content_id(id).io()?;
        let (blob, size): (u64, u64) = self
            .db
            .prepare_cached("SELECT ordinal,size FROM blobs WHERE id=?1")
            .io()?
            .query_row([id], |row| Ok((row.get(0)?, row.get(1)?)))
            .io()?;
        let end = range_end(offset, length, size)?;
        let mut result = Vec::new();
        result.try_reserve_exact(length).io()?;
        if offset == end {
            return Ok(result);
        }
        let mut statement = self
            .db
            .prepare_cached(
                "SELECT part,content,digest FROM chunks
             WHERE blob=?1 AND part BETWEEN ?2 AND ?3 ORDER BY part",
            )
            .io()?;
        let mut rows = statement
            .query(params![
                blob,
                offset / CHUNK as u64,
                (end - 1) / CHUNK as u64
            ])
            .io()?;
        let mut cursor = offset;
        while let Some(row) = rows.next().io()? {
            let bytes = checked_chunk(row, cursor / CHUNK as u64, size)?;
            let start = usize::try_from(cursor % CHUNK as u64).io()?;
            let count = (length - result.len()).min(bytes.len().saturating_sub(start));
            let slice = bytes
                .get(start..start + count)
                .ok_or_else(|| invalid("missing blob interval"))?;
            result.extend_from_slice(slice);
            cursor += count as u64;
        }
        if cursor != end {
            return Err(invalid("truncated graph blob"));
        }
        Ok(result)
    }
}

pub(super) fn checked_chunk<'a>(
    row: &'a rusqlite::Row<'_>,
    expected: u64,
    size: u64,
) -> Result<&'a [u8]> {
    let part: u64 = row.get(0).io()?;
    let bytes = row.get_ref(1).io()?.as_blob().io()?;
    let digest: [u8; 32] = row.get(2).io()?;
    let start = part
        .checked_mul(CHUNK as u64)
        .filter(|&n| n < size)
        .ok_or_else(|| invalid("bad chunk offset"))?;
    if part != expected
        || bytes.len() as u64 != (size - start).min(CHUNK as u64)
        || Sha256::digest(bytes).as_slice() != digest
    {
        return Err(invalid("corrupt graph blob chunk"));
    }
    Ok(bytes)
}

// SQLite ordinals are signed. A cursor beyond the last representable row is exhausted
pub(super) fn ordinal(id: u64) -> i64 {
    i64::try_from(id).unwrap_or(i64::MAX)
}
