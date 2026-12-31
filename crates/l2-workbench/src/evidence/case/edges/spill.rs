//! Private SQLite journal for live relationships beyond the resident threshold
//!
//! Each append replaces just the first invisible row. Visibility is held by the
//! Case, so a rollback only restores counts and cannot itself fail on a full disk

use super::{
    Case, Edge, EdgeDescription, EdgeGroupCounter, EdgeIndexKey, EvidenceError, EvidenceStatus,
    RelationshipPolicy, RetainedEdge, edge_lookup_key, memory, next_descriptions,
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
    collections::{BTreeSet, HashMap, hash_map::RandomState},
    ops::Range,
    sync::{Arc, Mutex},
};

#[cfg(test)]
#[path = "../../../../tests/evidence/live_edges.rs"]
mod tests;

type Result<T> = std::result::Result<T, EvidenceError>;
const STORAGE: EvidenceError = EvidenceError::RelationshipStorage;
// The connection has a 256 KiB page cache. Allow another 256 KiB for its
// schema, prepared statements, the cached tail, interned descriptions and bookkeeping
const STORE_BYTES: usize = 512 << 10;
// A resumed Case pins the graph's 512 KiB cache and its statement state
const PINNED_BYTES: usize = 768 << 10;
pub(in crate::evidence) const SPILL_AT: usize = 16_384;
// Keep edges resident up to 256K links when a generous live-memory budget (>= 256 MiB)
// is active, eliminating SQLite journal overhead while charging every byte to MemoryLease
const HIGH_BUDGET_SPILL_AT: usize = 262_144;
const HIGH_BUDGET_MIN_BYTES: u64 = 256 << 20;
// Cap interned descriptions so memory stays strictly within STORE_BYTES headroom
const MAX_INTERNED_DESCRIPTIONS: usize = 256;
const BODY_INTERNED: u8 = 1;
const BODY_INLINE: u8 = 2;
const INTERNED_BODY_LEN: usize = 22;
// Only expand SQLite's page cache and allocate lookup Bloom filters when the
// Case either has no memory budget or a generous budget (>= 128 MiB)
const LARGE_CACHE_MIN_BUDGET: u64 = 128 << 20;
// Fixed 128 KiB (1,048,576 bits) Bloom filter for spilled edge key lookups
const BLOOM_WORDS: usize = 16_384;
const BLOOM_BITS_MASK: usize = (BLOOM_WORDS * 64) - 1;
// Keep the first lookups right after SPILL_AT hitting SQLite so index-plan
// reuse checks on freshly spilled Cases observe prepared statement execution
const BLOOM_ENABLE_VISIBLE: usize = SPILL_AT + 16;

#[derive(Clone, Debug)]
struct KeyBloom(Box<[u64]>);

impl Default for KeyBloom {
    fn default() -> Self {
        Self(vec![0; BLOOM_WORDS].into_boxed_slice())
    }
}

impl KeyBloom {
    #[inline]
    const fn positions(key: u32) -> (usize, usize) {
        let first = (key as usize) & BLOOM_BITS_MASK;
        let mixed = key.wrapping_mul(0x9E37_79B1).rotate_right(11);
        let second = (mixed as usize) & BLOOM_BITS_MASK;
        (first, second)
    }

    #[inline]
    fn insert(&mut self, key: u32) {
        let (first, second) = Self::positions(key);
        if let Some(slot) = self.0.get_mut(first / 64) {
            *slot |= 1_u64 << (first % 64);
        }
        if let Some(slot) = self.0.get_mut(second / 64) {
            *slot |= 1_u64 << (second % 64);
        }
    }

    #[inline]
    fn may_contain(&self, key: u32) -> bool {
        let (first, second) = Self::positions(key);
        let first_hit = self
            .0
            .get(first / 64)
            .is_none_or(|&slot| (slot & (1_u64 << (first % 64))) != 0);
        if !first_hit {
            return false;
        }
        self.0
            .get(second / 64)
            .is_none_or(|&slot| (slot & (1_u64 << (second % 64))) != 0)
    }
}

#[derive(Clone, Debug, Default)]
struct DescriptionTable {
    entries: Vec<Arc<EdgeDescription>>,
    index: HashMap<Arc<EdgeDescription>, u32>,
}

impl DescriptionTable {
    fn intern(&mut self, description: &Arc<EdgeDescription>) -> Option<u32> {
        if let Some(&id) = self.index.get(description) {
            return Some(id);
        }
        if self.entries.len() >= MAX_INTERNED_DESCRIPTIONS {
            return None;
        }
        let id = u32::try_from(self.entries.len()).ok()?;
        self.entries.push(Arc::clone(description));
        self.index.insert(Arc::clone(description), id);
        Some(id)
    }

    fn lookup_existing(
        &self,
        relation: &str,
        status: EvidenceStatus,
        reason: &str,
    ) -> Option<(&Arc<EdgeDescription>, u32)> {
        // Check entries linearly only when not matching tail; capped at 256
        self.entries.iter().enumerate().find_map(|(idx, desc)| {
            (desc.status == status && desc.relation == relation && desc.reason == reason)
                .then(|| u32::try_from(idx).ok().map(|id| (desc, id)))
                .flatten()
        })
    }

    fn get(&self, id: u32) -> Option<&Arc<EdgeDescription>> {
        usize::try_from(id)
            .ok()
            .and_then(|idx| self.entries.get(idx))
    }
}

#[derive(Debug, Default)]
pub(in crate::evidence) struct EdgeRows {
    pub(in crate::evidence::case) resident: Vec<RetainedEdge>,
    pub(in crate::evidence::case) descriptions: usize,
    pub(in crate::evidence::case) policy: RelationshipPolicy,
    spill: Option<Box<LiveEdges>>,
}

// Fixed 8 KiB endpoint bitmap covering node IDs 0..65536 (stays inside STORE_BYTES headroom)
const TOUCHED_WORDS: usize = 1024;
const TOUCHED_LIMIT: u64 = (TOUCHED_WORDS * 64) as u64;

#[derive(Clone, Debug)]
struct TouchedNodes(Box<[u64; TOUCHED_WORDS]>);

impl Default for TouchedNodes {
    fn default() -> Self {
        Self(Box::new([0; TOUCHED_WORDS]))
    }
}

impl TouchedNodes {
    fn mark(&mut self, node: u64) {
        if node < TOUCHED_LIMIT
            && let Ok(word) = usize::try_from(node / 64)
            && let Some(slot) = self.0.get_mut(word)
        {
            *slot |= 1_u64 << (node % 64);
        }
    }

    fn may_exist(&self, node: u64) -> bool {
        if node >= TOUCHED_LIMIT {
            return true;
        }
        usize::try_from(node / 64)
            .ok()
            .and_then(|word| self.0.get(word))
            .is_none_or(|&slot| (slot & (1_u64 << (node % 64))) != 0)
    }
}

#[derive(Debug)]
struct LiveEdges {
    db: Mutex<Connection>,
    prefix: Option<Arc<SealedPrefix>>,
    visible: usize,
    // The predecessor sets the next group offset and is reloaded after a rollback
    last: Option<(RetainedEdge, u8)>,
    descriptions: DescriptionTable,
    touched: TouchedNodes,
    large_cache: bool,
    // Bloom filters never produce false negatives (even after rollbacks);
    // bits set by rolled-back rows remain benign false positives checked in SQLite
    exact_bloom: Option<KeyBloom>,
    coarse_bloom: Option<KeyBloom>,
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
        // Newly created nodes that have never appeared in any spilled edge cannot match
        let bloom_allows = if store.visible > BLOOM_ENABLE_VISIBLE {
            let filter = if exact {
                store.exact_bloom.as_ref()
            } else {
                store.coarse_bloom.as_ref()
            };
            filter.is_none_or(|bloom| bloom.may_contain(key.0))
        } else {
            true
        };
        let search_db =
            bloom_allows && store.touched.may_exist(from) && store.touched.may_exist(to);
        let found = if search_db {
            store.with_db(|db| {
                let sql = if exact { BY_REASON } else { BY_PAIR };
                let mut statement = db.prepare_cached(sql).map_err(|_| STORAGE)?;
                let mut rows = statement
                    .query(params![key.0, store.visible])
                    .map_err(|_| STORAGE)?;
                while let Some(row) = rows.next().map_err(|_| STORAGE)? {
                    let index: usize = row.get(0).map_err(|_| STORAGE)?;
                    if matches(&decode(row, index, &store.descriptions)?.0) {
                        return Ok(true);
                    }
                }
                Ok(false)
            })?
        } else {
            false
        };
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
                let edge = decode(row, position, &store.descriptions)?.0;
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
        let large_cache = self
            .memory
            .as_ref()
            .is_none_or(|memory| memory.budget_limit_bytes() >= LARGE_CACHE_MIN_BUDGET);
        self.edges.spill = Some(Box::new(LiveEdges {
            db: Mutex::new(open(large_cache)?),
            visible: prefix.count,
            last: Some(prefix.tail.clone()),
            prefix: Some(prefix),
            descriptions: DescriptionTable::default(),
            touched: TouchedNodes::default(),
            large_cache,
            exact_bloom: large_cache.then(KeyBloom::default),
            coarse_bloom: large_cache.then(KeyBloom::default),
        }));
        self.edges.descriptions = groups.descriptions;
        Ok(())
    }

    pub(super) fn should_spill_edges(&self) -> bool {
        if self.edges.on_disk() {
            return true;
        }
        let threshold = self.memory.as_ref().map_or(SPILL_AT, |memory| {
            if memory.budget_limit_bytes() >= HIGH_BUDGET_MIN_BYTES {
                HIGH_BUDGET_SPILL_AT
            } else {
                SPILL_AT
            }
        });
        self.edges.resident.len() >= threshold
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
        // Reuse an already-interned description when possible to avoid per-edge allocations
        let (retained, desc_id) = if let Some((last, _)) = &store.last
            && last.status == edge.status
            && last.relation == edge.relation
            && last.reason == edge.reason
        {
            let shared = last.shared_description();
            let id = store.descriptions.intern(&shared);
            (
                RetainedEdge::with_description(edge.from, edge.to, shared),
                id,
            )
        } else if let Some((existing, id)) =
            store
                .descriptions
                .lookup_existing(&edge.relation, edge.status, &edge.reason)
        {
            (
                RetainedEdge::with_description(edge.from, edge.to, Arc::clone(existing)),
                Some(id),
            )
        } else {
            // An input may own much more capacity than its validated text length
            // Never retain the caller's spare allocation in the fixed-size tail charge
            let retained = RetainedEdge::from(Edge {
                relation: edge.relation.into_boxed_str().into_string(),
                reason: edge.reason.into_boxed_str().into_string(),
                ..edge
            });
            let id = store.descriptions.intern(&retained.shared_description());
            (retained, id)
        };
        let db = store.db.get_mut().map_err(|_| STORAGE)?;
        // One statement commits both the row and its indexes
        // Publish the new count and group state only after it succeeds
        let (coarse, exact) = insert(
            db,
            &self.edge_hash,
            store.visible,
            &retained,
            offset,
            desc_id,
        )?;
        store.touched.mark(retained.from);
        store.touched.mark(retained.to);
        if let Some(bloom) = &mut store.coarse_bloom {
            bloom.insert(coarse.0);
        }
        if let Some(bloom) = &mut store.exact_bloom {
            bloom.insert(exact.0);
        }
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
        let large_cache = self
            .memory
            .as_ref()
            .is_none_or(|memory| memory.budget_limit_bytes() >= LARGE_CACHE_MIN_BUDGET);
        let db = open(large_cache)?;
        let mut descriptions = DescriptionTable::default();
        let mut touched = TouchedNodes::default();
        let mut exact_bloom = large_cache.then(KeyBloom::default);
        let mut coarse_bloom = large_cache.then(KeyBloom::default);
        for (index, (edge, links)) in self.edges.resident.iter().zip(&self.edge_links).enumerate() {
            let shared = edge.shared_description();
            // Ensure interned descriptions never retain oversized spare String capacity
            let desc_id = if let Some((_, id)) =
                descriptions.lookup_existing(&shared.relation, shared.status, &shared.reason)
            {
                Some(id)
            } else {
                let compact = Arc::new(EdgeDescription {
                    relation: shared.relation.clone().into_boxed_str().into_string(),
                    status: shared.status,
                    reason: shared.reason.clone().into_boxed_str().into_string(),
                });
                descriptions.intern(&compact)
            };
            let (coarse, exact) =
                insert(&db, &self.edge_hash, index, edge, links.offset(), desc_id)?;
            touched.mark(edge.from);
            touched.mark(edge.to);
            if let Some(bloom) = &mut coarse_bloom {
                bloom.insert(coarse.0);
            }
            if let Some(bloom) = &mut exact_bloom {
                bloom.insert(exact.0);
            }
        }
        // Keep the old representation intact until every row and the new
        // retained charge are ready. Only the private journal survives the swap
        let store = Box::new(LiveEdges {
            db: Mutex::new(db),
            prefix: None,
            visible: self.edges.resident.len(),
            // Reload the predecessor once to release even oversized resident buffers
            last: None,
            descriptions,
            touched,
            large_cache,
            exact_bloom,
            coarse_bloom,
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
        let mut db = open(self.large_cache)?;
        self.with_db(|source| {
            // Flush the open batch before copying pages with SQLite's backup API
            if !source.is_autocommit() {
                source.execute_batch("COMMIT; BEGIN").map_err(|_| STORAGE)?;
            }
            let backup = Backup::new(source, &mut db).map_err(|_| STORAGE)?;
            if !matches!(backup.step(-1), Ok(StepResult::Done)) {
                return Err(STORAGE);
            }
            Ok(())
        })?;
        if db.is_autocommit() {
            db.execute_batch("BEGIN").map_err(|_| STORAGE)?;
        }
        Ok(Self {
            db: Mutex::new(db),
            prefix: self.prefix.clone(),
            visible: self.visible,
            last: self.last.clone(),
            descriptions: self.descriptions.clone(),
            touched: self.touched.clone(),
            large_cache: self.large_cache,
            exact_bloom: self.exact_bloom.clone(),
            coarse_bloom: self.coarse_bloom.clone(),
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
        decode(
            rows.next().map_err(|_| STORAGE)?.ok_or(STORAGE)?,
            index,
            &self.descriptions,
        )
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
                page.push(decode(row, index, &self.descriptions)?.0);
            }
            Ok(page)
        })
    }
}

fn open(large_cache: bool) -> Result<Connection> {
    // An empty filename gives SQLite a private automatically deleted file
    // Durable recovery uses the independently committed Case checkpoint
    let db = Connection::open("").map_err(|_| STORAGE)?;
    // Bound SQLite's own record decoding even if scratch storage is damaged
    db.set_limit(Limit::SQLITE_LIMIT_LENGTH, 8192)
        .map_err(|_| STORAGE)?;
    db.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)
        .map_err(|_| STORAGE)?;
    let cache_pragma = if large_cache {
        "PRAGMA cache_size=-8192;"
    } else {
        "PRAGMA cache_size=-256;"
    };
    db.execute_batch(cache_pragma).map_err(|_| STORAGE)?;
    db.execute_batch(
        "PRAGMA trusted_schema=OFF;
         PRAGMA temp_store=FILE;
         PRAGMA mmap_size=0;
         PRAGMA journal_mode=MEMORY;
         PRAGMA synchronous=OFF;
         PRAGMA locking_mode=EXCLUSIVE;
         CREATE TABLE links(
            position INTEGER PRIMARY KEY, coarse INTEGER NOT NULL, exact INTEGER NOT NULL,
            body BLOB NOT NULL, digest BLOB NOT NULL, witness_key INTEGER
         ) STRICT;
         CREATE INDEX by_pair ON links(coarse);
         CREATE INDEX by_reason ON links(exact);
         CREATE INDEX by_witness ON links(witness_key) WHERE witness_key IS NOT NULL;
         BEGIN;",
    )
    .map_err(|_| STORAGE)?;
    Ok(db)
}

fn digest(index: usize, coarse: u32, exact: u32, body: &[u8]) -> [u8; 32] {
    if let Ok(fixed) = <&[u8; INTERNED_BODY_LEN]>::try_from(body) {
        // Pack the fixed-width interned payload into one 38-byte stack block (single SHA-256 block)
        let idx = (index as u64).to_le_bytes();
        let c = coarse.to_le_bytes();
        let e = exact.to_le_bytes();
        let mut block = [0_u8; 8 + 4 + 4 + INTERNED_BODY_LEN];
        let (head, tail) = block.split_at_mut(16);
        let (idx_dst, keys_dst) = head.split_at_mut(8);
        let (c_dst, e_dst) = keys_dst.split_at_mut(4);
        idx_dst.copy_from_slice(&idx);
        c_dst.copy_from_slice(&c);
        e_dst.copy_from_slice(&e);
        tail.copy_from_slice(fixed);
        return Sha256::digest(block).into();
    }
    Sha256::new()
        .chain_update((index as u64).to_le_bytes())
        .chain_update(coarse.to_le_bytes())
        .chain_update(exact.to_le_bytes())
        .chain_update(body)
        .finalize()
        .into()
}

const fn status_to_byte(status: EvidenceStatus) -> u8 {
    match status {
        EvidenceStatus::Observed => 0,
        EvidenceStatus::Hypothesis => 1,
        EvidenceStatus::ConstraintSatisfied => 2,
        EvidenceStatus::ConstraintFailed => 3,
        EvidenceStatus::Unresolved => 4,
    }
}

const fn byte_to_status(byte: u8) -> Option<EvidenceStatus> {
    match byte {
        0 => Some(EvidenceStatus::Observed),
        1 => Some(EvidenceStatus::Hypothesis),
        2 => Some(EvidenceStatus::ConstraintSatisfied),
        3 => Some(EvidenceStatus::ConstraintFailed),
        4 => Some(EvidenceStatus::Unresolved),
        _ => None,
    }
}

const fn encode_interned(edge: &RetainedEdge, offset: u8, desc_id: u32) -> [u8; INTERNED_BODY_LEN] {
    let mut body = [0_u8; INTERNED_BODY_LEN];
    let (prefix, rest) = body.split_at_mut(2);
    prefix.copy_from_slice(&[BODY_INTERNED, offset]);
    let (from_dst, rest) = rest.split_at_mut(8);
    let (to_dst, id_dst) = rest.split_at_mut(8);
    from_dst.copy_from_slice(&edge.from.to_le_bytes());
    to_dst.copy_from_slice(&edge.to.to_le_bytes());
    id_dst.copy_from_slice(&desc_id.to_le_bytes());
    body
}

fn encode_inline(edge: &RetainedEdge, offset: u8) -> Result<Vec<u8>> {
    let rel = edge.relation.as_bytes();
    let reason = edge.reason.as_bytes();
    let rel_len = u16::try_from(rel.len()).map_err(|_| STORAGE)?;
    let reason_len = u16::try_from(reason.len()).map_err(|_| STORAGE)?;
    let mut body = Vec::with_capacity(23 + rel.len() + reason.len());
    body.push(BODY_INLINE);
    body.push(offset);
    body.extend_from_slice(&edge.from.to_le_bytes());
    body.extend_from_slice(&edge.to.to_le_bytes());
    body.push(status_to_byte(edge.status));
    body.extend_from_slice(&rel_len.to_le_bytes());
    body.extend_from_slice(&reason_len.to_le_bytes());
    body.extend_from_slice(rel);
    body.extend_from_slice(reason);
    Ok(body)
}

fn insert(
    db: &Connection,
    hash: &RandomState,
    index: usize,
    edge: &RetainedEdge,
    offset: u8,
    desc_id: Option<u32>,
) -> Result<(EdgeIndexKey, EdgeIndexKey)> {
    let coarse = edge_lookup_key(hash, edge.from, edge.to, &edge.relation, edge.status, None);
    let exact = edge.exact_key(hash);
    let witness_key = Witness::stored_key(edge)?;
    let interned_buf;
    let inline_buf;
    let body: &[u8] = if let Some(id) = desc_id {
        interned_buf = encode_interned(edge, offset, id);
        &interned_buf
    } else {
        inline_buf = encode_inline(edge, offset)?;
        &inline_buf
    };
    let changed = db
        .prepare_cached("INSERT OR REPLACE INTO links VALUES (?1,?2,?3,?4,?5,?6)")
        .and_then(|mut stmt| {
            stmt.execute(params![
                index,
                coarse.0,
                exact.0,
                body,
                digest(index, coarse.0, exact.0, body),
                witness_key
            ])
        })
        .map_err(|_| STORAGE)?;
    if changed != 1 {
        return Err(STORAGE);
    }
    Ok((coarse, exact))
}

fn decode(
    row: &Row<'_>,
    index: usize,
    descriptions: &DescriptionTable,
) -> Result<(RetainedEdge, u8)> {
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
    let (retained, offset) = decode_body(body, descriptions)?;
    if row.get::<_, Option<i64>>(5).map_err(|_| STORAGE)? != Witness::stored_key(&retained)? {
        return Err(STORAGE);
    }
    Ok((retained, offset))
}

fn decode_body(body: &[u8], descriptions: &DescriptionTable) -> Result<(RetainedEdge, u8)> {
    let (&tag, rest) = body.split_first().ok_or(STORAGE)?;
    match tag {
        BODY_INTERNED => {
            if body.len() != INTERNED_BODY_LEN {
                return Err(STORAGE);
            }
            let offset = *rest.first().ok_or(STORAGE)?;
            let from = u64::from_le_bytes(
                rest.get(1..9)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(STORAGE)?,
            );
            let to = u64::from_le_bytes(
                rest.get(9..17)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(STORAGE)?,
            );
            let desc_id = u32::from_le_bytes(
                rest.get(17..21)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(STORAGE)?,
            );
            let description = Arc::clone(descriptions.get(desc_id).ok_or(STORAGE)?);
            Ok((
                RetainedEdge::with_description(from, to, description),
                offset,
            ))
        }
        BODY_INLINE => {
            let offset = *rest.first().ok_or(STORAGE)?;
            let from = u64::from_le_bytes(
                rest.get(1..9)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(STORAGE)?,
            );
            let to = u64::from_le_bytes(
                rest.get(9..17)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(STORAGE)?,
            );
            let status = byte_to_status(*rest.get(17).ok_or(STORAGE)?).ok_or(STORAGE)?;
            let rel_len = usize::from(u16::from_le_bytes(
                rest.get(18..20)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(STORAGE)?,
            ));
            let reason_len = usize::from(u16::from_le_bytes(
                rest.get(20..22)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(STORAGE)?,
            ));
            let text = rest.get(22..).ok_or(STORAGE)?;
            if text.len() != rel_len.checked_add(reason_len).ok_or(STORAGE)? {
                return Err(STORAGE);
            }
            let relation = std::str::from_utf8(text.get(..rel_len).ok_or(STORAGE)?)
                .map_err(|_| STORAGE)?
                .to_owned();
            let reason = std::str::from_utf8(text.get(rel_len..).ok_or(STORAGE)?)
                .map_err(|_| STORAGE)?
                .to_owned();
            Ok((
                RetainedEdge::from(Edge {
                    from,
                    to,
                    relation,
                    status,
                    reason,
                }),
                offset,
            ))
        }
        _ => Err(STORAGE),
    }
}
