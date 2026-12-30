//! Private SQLite journal for live relationships beyond the resident threshold
//!
//! Each append replaces just the first invisible row. Visibility is held by the
//! Case, so a rollback only restores counts and cannot itself fail on a full disk

use super::{
    Case, Edge, EdgeGroupCounter, EdgeIndexKey, EvidenceError, RelationshipPolicy, RetainedEdge,
    edge_lookup_key, memory, next_descriptions,
};
use crate::evidence::DiskGraph;
use rusqlite::{
    Connection, Row,
    backup::{Backup, StepResult},
    limits::Limit,
    params,
};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::{BTreeSet, hash_map::RandomState},
    ops::Range,
    sync::{Arc, Mutex},
};

#[cfg(test)]
#[path = "../../../../tests/evidence/live_edges.rs"]
mod tests;

type Result<T> = std::result::Result<T, EvidenceError>;
const STORAGE: EvidenceError = EvidenceError::RelationshipStorage;
// The connection has a 256 KiB page cache. Allow another 256 KiB for its
// schema, prepared statements, the cached tail and SQLite page bookkeeping
const STORE_BYTES: usize = 512 << 10;
// A resumed Case pins the graph's 512 KiB cache and its statement state
const PINNED_BYTES: usize = 768 << 10;
pub(in crate::evidence) const SPILL_AT: usize = 16_384;

#[derive(Debug, Default)]
pub(in crate::evidence) struct EdgeRows {
    pub(in crate::evidence::case) resident: Vec<RetainedEdge>,
    pub(in crate::evidence::case) descriptions: usize,
    pub(in crate::evidence::case) policy: RelationshipPolicy,
    spill: Option<Box<LiveEdges>>,
}

#[derive(Debug)]
struct LiveEdges {
    db: Mutex<Connection>,
    prefix: Option<Arc<SealedPrefix>>,
    visible: usize,
    // The predecessor sets the next group offset and is reloaded after a rollback
    last: Option<(RetainedEdge, u8)>,
}

#[derive(Debug)]
struct SealedPrefix {
    // Clones share the same verified read transaction. Close the connection
    // before its temporary directory, including on platforms that lock open files
    graph: Mutex<DiskGraph>,
    _directory: tempfile::TempDir,
    count: usize,
    tail: (RetainedEdge, u8),
}

// rusqlite clears bindings on cache return. With STAT4, a bare indexed
// parameter then recompiles the query on every lookup. These keys are
// always integers. Cast only the binding so the index remains usable
const BY_REASON: &str = "SELECT position,body,digest,coarse,exact,witness_key FROM links
                         WHERE exact=CAST(?1 AS INTEGER) AND position<?2 ORDER BY position DESC";
const BY_PAIR: &str = "SELECT position,body,digest,coarse,exact,witness_key FROM links
                       WHERE coarse=CAST(?1 AS INTEGER) AND position<?2 ORDER BY position DESC";
const BY_WITNESS: &str = "SELECT position,body,digest,coarse,exact,witness_key FROM links
                          WHERE witness_key=CAST(?1 AS INTEGER) AND position<?2 ORDER BY position";

impl EdgeRows {
    pub(in crate::evidence) fn len(&self) -> usize {
        self.spill
            .as_ref()
            .map_or(self.resident.len(), |store| store.visible)
    }

    pub(in crate::evidence::case) const fn on_disk(&self) -> bool {
        self.spill.is_some()
    }

    pub(in crate::evidence::case) fn store_bytes(&self) -> Option<usize> {
        self.spill.as_ref().map(|store| {
            STORE_BYTES
                + if store.prefix.is_some() {
                    PINNED_BYTES
                } else {
                    0
                }
        })
    }

    pub(in crate::evidence::case) fn try_clone(&self) -> Result<Self> {
        let spill = self
            .spill
            .as_deref()
            .map(LiveEdges::try_clone)
            .transpose()?
            .map(Box::new);
        Ok(Self {
            resident: self.resident.clone(),
            descriptions: self.descriptions,
            policy: self.policy,
            spill,
        })
    }

    pub(in crate::evidence) fn read(&self, span: Range<usize>) -> Result<Cow<'_, [RetainedEdge]>> {
        if let Some(store) = &self.spill {
            return store.read(span).map(Cow::Owned);
        }
        self.resident.get(span).map(Cow::Borrowed).ok_or(STORAGE)
    }

    pub(super) fn rewind(&mut self, length: usize) {
        if let Some(store) = &mut self.spill {
            store.visible = length;
            store.last = None;
        }
    }

    pub(super) fn lookup(
        &self,
        key: EdgeIndexKey,
        exact: bool,
        (from, to): (u64, u64),
        matches: impl Fn(&RetainedEdge) -> bool,
    ) -> Result<bool> {
        let store = self.spill.as_deref().ok_or(STORAGE)?;
        let found = store.with_db(|db| {
            let sql = if exact { BY_REASON } else { BY_PAIR };
            let mut statement = db.prepare_cached(sql).map_err(|_| STORAGE)?;
            let mut rows = statement
                .query(params![key.0, store.visible])
                .map_err(|_| STORAGE)?;
            while let Some(row) = rows.next().map_err(|_| STORAGE)? {
                let index: usize = row.get(0).map_err(|_| STORAGE)?;
                if matches(&decode(row, index)?.0) {
                    return Ok(true);
                }
            }
            Ok(false)
        })?;
        if !found && let Some(prefix) = &store.prefix {
            return prefix
                .graph
                .lock()
                .map_err(|_| STORAGE)?
                .any_incident(from, false, Some(to), matches)
                .map_err(|_| STORAGE);
        }
        Ok(found)
    }
}

// These relation families are disjoint. A single partial index can address
// both directions without adding another column or indexing unrelated edges
#[derive(Clone, Copy, Eq, PartialEq)]
enum Witness {
    Mapping(u64),
    Record(u64),
}

impl Witness {
    fn from_link(edge: &RetainedEdge) -> Option<(Self, u64)> {
        match edge.relation.as_str() {
            "mapped_by" => Some((Self::Mapping(edge.from), edge.to)),
            "candidate_from" | "assembled_from" => Some((Self::Record(edge.to), edge.from)),
            _ => None,
        }
    }

    fn key(self) -> Result<i64> {
        // Canonical Case IDs are positive, leaving negative keys for incoming links
        match self {
            Self::Mapping(id) => i64::try_from(id).map_err(|_| STORAGE),
            Self::Record(id) => Ok(-i64::try_from(id).map_err(|_| STORAGE)?),
        }
    }

    fn stored_key(edge: &RetainedEdge) -> Result<Option<i64>> {
        Self::from_link(edge)
            .map(|(witness, _)| witness.key())
            .transpose()
    }
}

impl Case {
    /// Distinct mapping witnesses for one input, including conflicting candidates
    ///
    /// # Errors
    /// Returns a storage error on unreadable or corrupt relationship rows
    pub fn mapping_receipts(&self, input: u64) -> Result<BTreeSet<u64>> {
        self.witnesses(Witness::Mapping(input))
    }

    /// Return distinct candidate and assembly origins for one record in node ID order
    ///
    /// All relationship statuses contribute, including hypotheses
    ///
    /// # Errors
    /// Returns a storage error on unreadable or corrupt relationship rows
    pub fn record_origins(&self, target: u64) -> Result<BTreeSet<u64>> {
        self.witnesses(Witness::Record(target))
    }

    fn witnesses(&self, selected: Witness) -> Result<BTreeSet<u64>> {
        let (Witness::Mapping(node) | Witness::Record(node)) = selected;
        if !self.has_node(node) {
            return Ok(BTreeSet::new());
        }
        let Some(store) = &self.edges.spill else {
            return Ok(self
                .edges
                .resident
                .iter()
                .filter_map(Witness::from_link)
                .filter_map(|(witness, other)| (witness == selected).then_some(other))
                .collect());
        };
        // Framing and validation resolve one node at a time. Seek to its
        // witnesses and exclude all rolled-back ordinals from the lookup
        let mut ids = store.with_db(|db| {
            let mut statement = db.prepare_cached(BY_WITNESS).map_err(|_| STORAGE)?;
            let mut rows = statement
                .query(params![selected.key()?, store.visible])
                .map_err(|_| STORAGE)?;
            let mut ids = BTreeSet::new();
            while let Some(row) = rows.next().map_err(|_| STORAGE)? {
                let position = row.get(0).map_err(|_| STORAGE)?;
                let edge = decode(row, position)?.0;
                let (witness, other) = Witness::from_link(&edge).ok_or(STORAGE)?;
                if witness != selected {
                    return Err(STORAGE);
                }
                ids.insert(other);
            }
            Ok(ids)
        })?;
        if let Some(prefix) = &store.prefix {
            let incoming = matches!(selected, Witness::Record(_));
            prefix
                .graph
                .lock()
                .map_err(|_| STORAGE)?
                .any_incident(node, incoming, None, |edge| {
                    if let Some((witness, other)) = Witness::from_link(edge)
                        && witness == selected
                    {
                        ids.insert(other);
                    }
                    false
                })
                .map_err(|_| STORAGE)?;
        }
        Ok(ids)
    }

    pub(in crate::evidence) fn attach_workspace_prefix(
        &mut self,
        graph: DiskGraph,
        directory: tempfile::TempDir,
        groups: EdgeGroupCounter,
    ) -> Result<()> {
        let prefix = Arc::new(SealedPrefix {
            graph: Mutex::new(graph),
            _directory: directory,
            count: groups.links,
            tail: (groups.last.ok_or(STORAGE)?, groups.offset),
        });
        if let Some(memory) = &mut self.memory {
            memory.reserve_graph(STORE_BYTES + PINNED_BYTES)?;
        }
        self.edges.spill = Some(Box::new(LiveEdges {
            db: Mutex::new(open()?),
            visible: prefix.count,
            last: Some(prefix.tail.clone()),
            prefix: Some(prefix),
        }));
        self.edges.descriptions = groups.descriptions;
        Ok(())
    }

    pub(super) const fn should_spill_edges(&self) -> bool {
        self.edges.on_disk() || self.edges.resident.len() >= SPILL_AT
    }

    pub(super) fn append_spilled(&mut self, edge: Edge) -> Result<()> {
        if !self.edges.on_disk() {
            self.spill_edges()?;
        }
        let store = self.edges.spill.as_deref_mut().ok_or(STORAGE)?;
        if store.last.is_none() && store.visible != 0 {
            store.last = Some(store.previous()?);
        }
        let offset = store
            .last
            .as_ref()
            .map_or(0, |(last, offset)| last.next_offset(&edge, *offset));
        let descriptions = next_descriptions(
            self.edges.descriptions,
            offset,
            store.visible + 1,
            self.edges.policy,
        )?;
        // An input may own much more capacity than its validated text length
        // Never retain the caller's spare allocation in the fixed-size tail charge
        let retained = RetainedEdge::from(Edge {
            relation: edge.relation.into_boxed_str().into_string(),
            reason: edge.reason.into_boxed_str().into_string(),
            ..edge
        });
        let db = store.db.get_mut().map_err(|_| STORAGE)?;
        // One statement commits both the row and its indexes
        // Publish the new count and group state only after it succeeds
        insert(db, &self.edge_hash, store.visible, &retained, offset)?;
        store.visible += 1;
        store.last = Some((retained, offset));
        self.edges.descriptions = descriptions;
        Ok(())
    }

    fn spill_edges(&mut self) -> Result<()> {
        if self.edges.resident.len() != self.edge_links.len() {
            return Err(STORAGE);
        }
        let _scratch = self
            .memory
            .as_ref()
            .map(|m| m.try_scratch(STORE_BYTES as u64))
            .transpose()?;
        let mut db = open()?;
        let transaction = db.transaction().map_err(|_| STORAGE)?;
        for (index, (edge, links)) in self.edges.resident.iter().zip(&self.edge_links).enumerate() {
            insert(&transaction, &self.edge_hash, index, edge, links.offset())?;
        }
        transaction.commit().map_err(|_| STORAGE)?;
        // Keep the old representation intact until every row and the new
        // retained charge are ready. Only the private journal survives the swap
        let store = Box::new(LiveEdges {
            db: Mutex::new(db),
            prefix: None,
            visible: self.edges.resident.len(),
            // Reload the predecessor once to release even oversized resident buffers
            last: None,
        });
        if self.memory.is_some() {
            let released = memory::resident_edge_bytes(self)?
                .checked_sub(STORE_BYTES)
                .ok_or(STORAGE)?;
            if let Some(memory) = &mut self.memory {
                memory.release_graph(released)?;
            }
        }
        self.edges.resident = Vec::new();
        self.edges.spill = Some(store);
        self.edge_links = Vec::new();
        self.edge_index = std::collections::HashMap::new();
        Ok(())
    }
}

impl LiveEdges {
    // Detach one page or lookup before control returns to the caller
    // In particular no serializer or visitor holds a connection lock
    fn with_db<T>(&self, read: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let db = self.db.lock().map_err(|_| STORAGE)?;
        let result = read(&db);
        drop(db);
        result
    }

    fn try_clone(&self) -> Result<Self> {
        let mut db = open()?;
        self.with_db(|source| {
            let backup = Backup::new(source, &mut db).map_err(|_| STORAGE)?;
            if !matches!(backup.step(-1), Ok(StepResult::Done)) {
                return Err(STORAGE);
            }
            Ok(())
        })?;
        Ok(Self {
            db: Mutex::new(db),
            prefix: self.prefix.clone(),
            visible: self.visible,
            last: self.last.clone(),
        })
    }

    fn previous(&mut self) -> Result<(RetainedEdge, u8)> {
        if let Some(prefix) = &self.prefix
            && self.visible == prefix.count
        {
            return Ok(prefix.tail.clone());
        }
        let db = self.db.get_mut().map_err(|_| STORAGE)?;
        let mut statement = db
            .prepare_cached(
                "SELECT position,body,digest,coarse,exact,witness_key FROM links WHERE position=?1",
            )
            .map_err(|_| STORAGE)?;
        let index = self.visible.checked_sub(1).ok_or(STORAGE)?;
        let mut rows = statement.query([index]).map_err(|_| STORAGE)?;
        decode(rows.next().map_err(|_| STORAGE)?.ok_or(STORAGE)?, index)
    }

    fn read(&self, mut span: Range<usize>) -> Result<Vec<RetainedEdge>> {
        if !(span.start..=self.visible).contains(&span.end) {
            return Err(STORAGE);
        }
        let mut page = Vec::new();
        page.try_reserve_exact(span.len())
            .map_err(|_| EvidenceError::AllocationFailed {
                field: "relationship page",
            })?;
        // Journal ordinals continue the sealed sequence. A boundary page may
        // include both sources, but each lock is released before taking the next
        if let Some(prefix) = &self.prefix
            && span.start < prefix.count
        {
            let end = span.end.min(prefix.count);
            prefix
                .graph
                .lock()
                .map_err(|_| STORAGE)?
                .read_relationships(span.start..end, &mut page)
                .map_err(|_| STORAGE)?;
            span.start = end;
            if span.is_empty() {
                return Ok(page);
            }
        }
        self.with_db(|db| {
            let mut statement = db
                .prepare_cached(
                    "SELECT position,body,digest,coarse,exact,witness_key FROM links
                     WHERE position>=?1 AND position<?2 ORDER BY position",
                )
                .map_err(|_| STORAGE)?;
            let mut rows = statement
                .query([span.start, span.end])
                .map_err(|_| STORAGE)?;
            for index in span {
                let row = rows.next().map_err(|_| STORAGE)?.ok_or(STORAGE)?;
                page.push(decode(row, index)?.0);
            }
            Ok(page)
        })
    }
}

fn open() -> Result<Connection> {
    // An empty filename gives SQLite a private automatically deleted file
    // Durable recovery uses the independently committed Case checkpoint
    let db = Connection::open("").map_err(|_| STORAGE)?;
    // Bound SQLite's own record decoding even if scratch storage is damaged
    db.set_limit(Limit::SQLITE_LIMIT_LENGTH, 8192)
        .map_err(|_| STORAGE)?;
    db.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)
        .map_err(|_| STORAGE)?;
    db.execute_batch(
        "PRAGMA trusted_schema=OFF;
         PRAGMA cache_size=-256;
         PRAGMA temp_store=FILE;
         PRAGMA mmap_size=0;
         CREATE TABLE links(
            position INTEGER PRIMARY KEY, coarse INTEGER NOT NULL, exact INTEGER NOT NULL,
            body BLOB NOT NULL, digest BLOB NOT NULL, witness_key INTEGER
         ) STRICT;
         CREATE INDEX by_pair ON links(coarse);
         CREATE INDEX by_reason ON links(exact);
         CREATE INDEX by_witness ON links(witness_key) WHERE witness_key IS NOT NULL;",
    )
    .map_err(|_| STORAGE)?;
    Ok(db)
}

fn digest(index: usize, coarse: u32, exact: u32, body: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(index.to_le_bytes())
        .chain_update(coarse.to_le_bytes())
        .chain_update(exact.to_le_bytes())
        .chain_update(body)
        .finalize()
        .into()
}

fn insert(
    db: &Connection,
    hash: &RandomState,
    index: usize,
    edge: &RetainedEdge,
    offset: u8,
) -> Result<()> {
    let coarse = edge_lookup_key(hash, edge.from, edge.to, &edge.relation, edge.status, None);
    let exact = edge.exact_key(hash);
    let body = serde_json::to_vec(&(edge, offset)).map_err(|_| STORAGE)?;
    let witness_key = Witness::stored_key(edge)?;
    let changed = db
        .prepare_cached("INSERT OR REPLACE INTO links VALUES (?1,?2,?3,?4,?5,?6)")
        .and_then(|mut stmt| {
            stmt.execute(params![
                index,
                coarse.0,
                exact.0,
                &body,
                digest(index, coarse.0, exact.0, &body),
                witness_key
            ])
        })
        .map_err(|_| STORAGE)?;
    if changed != 1 {
        return Err(STORAGE);
    }
    Ok(())
}

fn decode(row: &Row<'_>, index: usize) -> Result<(RetainedEdge, u8)> {
    let body = row
        .get_ref(1)
        .map_err(|_| STORAGE)?
        .as_blob()
        .map_err(|_| STORAGE)?;
    let checksum: [u8; 32] = row.get(2).map_err(|_| STORAGE)?;
    let coarse: u32 = row.get(3).map_err(|_| STORAGE)?;
    let exact: u32 = row.get(4).map_err(|_| STORAGE)?;
    if row.get::<_, usize>(0).map_err(|_| STORAGE)? != index
        || checksum != digest(index, coarse, exact, body)
    {
        return Err(STORAGE);
    }
    let (edge, offset): (Edge, u8) = serde_json::from_slice(body).map_err(|_| STORAGE)?;
    let retained = RetainedEdge::from(edge);
    if row.get::<_, Option<i64>>(5).map_err(|_| STORAGE)? != Witness::stored_key(&retained)? {
        return Err(STORAGE);
    }
    Ok((retained, offset))
}
