//! Verify ordered contents and restore a standalone Case or a pinned workspace

use super::{CHUNK, DiskGraph, EdgeFilter, GraphRead, Io, PAGE, Seal, batch, invalid, links, read};
use crate::{
    evidence::{
        Case, MAX_LIMITATIONS, MAX_SOURCES,
        case::{EdgeGroupCounter, SPILL_AT, validate_content_id},
    },
    job::MemoryBudget,
};
use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};
use std::io::Result;

impl DiskGraph {
    /// Recompute graph identity, blob hashes, packet mappings and graph references
    ///
    /// # Errors
    /// Reports missing, inconsistent or corrupt data and storage failures
    pub fn verify(&self) -> Result<()> {
        self.process(None, None)
    }

    /// Restore a verified graph when it is representable as an in-memory Case
    ///
    /// # Errors
    /// Rejects corruption or legacy quotas. Use [`GraphRead`] for larger graphs
    pub fn restore_case(&self) -> Result<Case> {
        self.restore(Case::new())
    }

    /// Restore a verified small Case while charging its retained allocations
    ///
    /// # Errors
    /// Rejects corruption, legacy quotas or insufficient memory admission
    pub fn restore_case_with_budget(&self, budget: &MemoryBudget) -> Result<Case> {
        self.restore(Case::with_memory_budget(budget).io()?)
    }

    /// Restore a verified workspace graph with the caller's explicit paged policy
    ///
    /// The per-node quotas, memory budget and reference checks remain in effect.
    /// A graph cannot select this policy through its schema, seal or any persisted receipt
    ///
    /// # Errors
    /// Rejects corrupted evidence, exhausted quotas or insufficient working memory
    pub fn restore_case_with_paged_relationships(
        &self,
        budget: Option<&MemoryBudget>,
    ) -> Result<Case> {
        self.restore(workspace_case(budget)?)
    }

    /// Resume from a private, read-only workspace copy opened with [`DiskGraph::open`]
    ///
    /// The caller transfers ownership of the temporary directory holding this copy.
    /// The verified generation is pinned until the last Case using its links is dropped.
    /// Small Cases release the directory immediately and keep the ordinary resident layout
    ///
    /// # Errors
    /// Rejects a writer, invalid evidence, insufficient memory or journal setup failures
    pub fn restore_workspace_case(
        self,
        budget: Option<&MemoryBudget>,
        staging: tempfile::TempDir,
    ) -> Result<Case> {
        // Close the database before removing its directory on every early return
        let directory = staging;
        let graph = self;
        if graph.db.is_autocommit() {
            return Err(invalid("workspace replay requires a pinned graph"));
        }
        if graph.metadata()?.edges <= SPILL_AT as u64 {
            return graph.restore_case_with_paged_relationships(budget);
        }
        let mut case = workspace_case(budget)?;
        let mut groups = EdgeGroupCounter::paged();
        graph.process(Some(&mut case), Some(&mut groups))?;
        // HTTP receipt references are checked against the pinned relationships
        case.attach_workspace_prefix(graph, directory, groups)
            .io()?;
        case.validate_resident_sections(true).io()?;
        case.restore_receipt_savings().io()?;
        Ok(case)
    }

    fn restore(&self, mut case: Case) -> Result<Case> {
        self.process(Some(&mut case), None)?;
        case.validate().io()?;
        case.restore_receipt_savings().io()?;
        Ok(case)
    }

    fn process(
        &self,
        mut case: Option<&mut Case>,
        prefix: Option<&mut EdgeGroupCounter>,
    ) -> Result<()> {
        let snapshot = self
            .db
            .is_autocommit()
            .then(|| self.db.unchecked_transaction())
            .transpose()
            .io()?;
        let expected = Seal::load(&self.db)?;
        if let Some(value) = case.as_deref_mut() {
            check_case_bounds(&expected, value)?;
            value.resource_limits.blob_bytes = expected.blob_limit;
            value.collection_complete = !expected.incomplete;
        }
        check_storage(&self.db)?;
        if let Some(target) = case.as_deref_mut()
            && target.is_paged()
            && target.memory_budget().is_some()
            && (expected.nodes.count >= PAGE as u64 || expected.blobs.count >= PAGE as u64)
        {
            // A seal alone cannot authorize large allocations. Count the actual rows
            // in this same read transaction before admitting the mutable arrays
            let (nodes, blobs): (u64, u64) = self
                .db
                .query_row(
                    "SELECT (SELECT count(*) FROM nodes),(SELECT count(*) FROM blobs)",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .io()?;
            if nodes != expected.nodes.count || blobs != expected.blobs.count {
                return Err(invalid("graph identity or count mismatch"));
            }
            target
                .reserve_workspace_rows(usize::try_from(nodes).io()?, usize::try_from(blobs).io()?)
                .io()?;
        }
        let mut actual = Seal {
            blob_limit: expected.blob_limit,
            incomplete: expected.incomplete,
            ..Seal::default()
        };
        self.visit_blobs(&mut actual, &expected, case.as_deref_mut())?;
        self.visit_packages(&mut actual, &expected, case.as_deref_mut())?;
        self.visit_sources(&mut actual, case.as_deref_mut())?;
        self.visit_nodes(&mut actual, case.as_deref_mut())?;
        self.visit_edges(&mut actual, case.as_deref_mut(), prefix)?;
        self.visit_limitations(&mut actual, case)?;
        if expected != actual {
            return Err(invalid("graph identity or count mismatch"));
        }
        if let Some(snapshot) = snapshot {
            snapshot.commit().io()?;
        }
        Ok(())
    }

    fn visit_blobs(
        &self,
        seal: &mut Seal,
        expected: &Seal,
        mut case: Option<&mut Case>,
    ) -> Result<()> {
        let mut manifest = self
            .db
            .prepare("SELECT ordinal,id,size FROM blobs ORDER BY ordinal")
            .io()?;
        let mut rows = manifest.query([]).io()?;
        while let Some(row) = rows.next().io()? {
            let ordinal: u64 = row.get(0).io()?;
            let id: String = row.get(1).io()?;
            let length: u64 = row.get(2).io()?;
            validate_content_id(&id).io()?;
            seal.blob(&id, length)?;
            if ordinal != seal.blobs.count
                || ordinal > expected.blobs.count
                || seal.blob_bytes > expected.blob_bytes
            {
                return Err(invalid("unordered graph blobs"));
            }
            let mut buffer = if let Some(target) = case.as_deref_mut() {
                // Never reserve a large allocation on a declared length alone
                let present: u64 = self
                    .db
                    .prepare_cached(
                        "SELECT coalesce(sum(length(content)),0) FROM chunks WHERE blob=?1",
                    )
                    .io()?
                    .query_row([ordinal], |r| r.get(0))
                    .io()?;
                if present != length {
                    return Err(invalid("missing graph content"));
                }
                Some(
                    target
                        .restore_blob_buffer(&id, usize::try_from(length).io()?)
                        .io()?,
                )
            } else {
                None
            };
            verify_blob(&self.db, ordinal, &id, length, buffer.as_mut())?;
            if let Some((target, bytes)) = case.as_deref_mut().zip(buffer) {
                target.commit_blob(id, bytes, usize::try_from(seal.blob_bytes).io()?);
            }
        }
        Ok(())
    }

    fn visit_sources(&self, seal: &mut Seal, mut case: Option<&mut Case>) -> Result<()> {
        loop {
            let sources = self.source_page(seal.sources.count, PAGE)?;
            if sources.is_empty() {
                break;
            }
            for (ordinal, source) in sources {
                seal.sources.push(&serde_json::to_vec(&source)?)?;
                if ordinal != seal.sources.count {
                    return Err(invalid("graph source sequence gap"));
                }
                if let Some(target) = case.as_deref_mut() {
                    let digest = source
                        .id
                        .strip_prefix("sha256:")
                        .ok_or_else(|| invalid("bad source ID"))?;
                    for label in std::iter::once(&source.label).chain(&source.aliases) {
                        target
                            .add_source(
                                label,
                                &source.kind,
                                source.length,
                                digest,
                                source.blob.as_deref(),
                            )
                            .io()?;
                    }
                }
            }
        }
        Ok(())
    }

    fn visit_nodes(&self, seal: &mut Seal, mut case: Option<&mut Case>) -> Result<()> {
        let mut lookup = self
            .db
            .prepare("SELECT 1 FROM packets WHERE source=?1 AND packet=?2 AND node=?3")
            .io()?;
        let mut count = 0_u64;
        loop {
            let nodes = self.node_page(seal.nodes.count, PAGE)?;
            if nodes.is_empty() {
                break;
            }
            for node in nodes {
                batch::validate_node(&self.db, &node, seal.nodes.count)?;
                for (source, packet) in batch::packets(&node) {
                    lookup
                        .query_row(params![source, packet.to_be_bytes(), node.id], |_| Ok(()))
                        .io()?;
                    count = count
                        .checked_add(1)
                        .ok_or_else(|| invalid("graph packet count overflow"))?;
                }
                seal.nodes.push_json(&node)?;
                if let Some(target) = case.as_deref_mut() {
                    target
                        .add_node(&node.kind, node.blob.as_deref(), node.ranges, node.details)
                        .io()?;
                }
            }
        }
        let total: u64 = self
            .db
            .query_row("SELECT count(*) FROM packets", [], |r| r.get(0))
            .io()?;
        if total != count {
            return Err(invalid("unexpected graph packet references"));
        }
        Ok(())
    }

    fn visit_edges(
        &self,
        seal: &mut Seal,
        mut case: Option<&mut Case>,
        mut prefix: Option<&mut EdgeGroupCounter>,
    ) -> Result<()> {
        loop {
            let edges = self.edge_page(EdgeFilter::All, seal.edges.count, PAGE)?;
            if edges.is_empty() {
                break;
            }
            for (ordinal, edge) in edges {
                let body = links::describe((&edge.relation, edge.status, &edge.reason))?;
                links::record(&mut seal.edges, edge.from, edge.to, &body)?;
                if ordinal != seal.edges.count {
                    return Err(invalid("graph link sequence gap"));
                }
                if let Some(groups) = prefix.as_deref_mut() {
                    // Descriptions were validated above and node ordinals are contiguous
                    if !(1..=seal.nodes.count).contains(&edge.from)
                        || !(1..=seal.nodes.count).contains(&edge.to)
                    {
                        return Err(invalid("workspace relationship has a missing endpoint"));
                    }
                    groups.observe(&edge).io()?;
                } else if let Some(target) = case.as_deref_mut() {
                    target.add_edge(edge).io()?;
                }
            }
        }
        Ok(())
    }

    fn visit_limitations(&self, seal: &mut Seal, mut case: Option<&mut Case>) -> Result<()> {
        loop {
            let limitations = self.limitation_page(seal.limitations.count, PAGE)?;
            if limitations.is_empty() {
                break;
            }
            for (ordinal, reason) in limitations {
                seal.limitations.push(reason.as_bytes())?;
                if ordinal != seal.limitations.count {
                    return Err(invalid("graph limitation sequence gap"));
                }
                if let Some(target) = case.as_deref_mut() {
                    target.restore_limitation(reason.into()).io()?;
                }
            }
        }
        Ok(())
    }
}

fn workspace_case(budget: Option<&MemoryBudget>) -> Result<Case> {
    let mut case = match budget {
        Some(budget) => Case::with_memory_budget(budget).io()?,
        None => Case::new(),
    };
    case.enable_paged_relationships();
    Ok(case)
}

fn check_case_bounds(seal: &Seal, case: &Case) -> Result<()> {
    if (seal.receipts.count > 0 && !case.is_paged())
        || seal.sources.count > MAX_SOURCES as u64
        || seal.blobs.count > case.blob_count_limit() as u64
        || seal.nodes.count > case.node_limit() as u64
        || seal.edges.count > case.logical_relationship_limit() as u64
        || seal.limitations.count > MAX_LIMITATIONS as u64
    {
        return Err(invalid(
            "graph exceeds selected Case bounds, use the paged reader",
        ));
    }
    Ok(())
}

fn check_storage(db: &Connection) -> Result<()> {
    let check: String = db
        .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))
        .io()?;
    if check != "ok"
        || db
            .prepare("PRAGMA foreign_key_check")
            .io()?
            .exists([])
            .io()?
    {
        return Err(invalid("damaged graph or dangling reference"));
    }
    // A page belonging to an inline node would escape the canonical digest
    if super::schema::contains(db, "node_ranges")?
        && db
            .prepare(
                "SELECT 1 FROM node_ranges r JOIN nodes n ON n.id=r.node
                       WHERE substr(n.body,1,1)<>CAST('[' AS BLOB)",
            )
            .io()?
            .exists([])
            .io()?
    {
        return Err(invalid("unexpected external node ranges"));
    }
    links::verify_lists(db)?;
    batch::check_blob_references(db, 0)
}

fn verify_blob(
    db: &Connection,
    ordinal: u64,
    id: &str,
    length: u64,
    mut buffer: Option<&mut Vec<u8>>,
) -> Result<()> {
    let mut statement = db
        .prepare_cached("SELECT part,content,digest FROM chunks WHERE blob=?1 ORDER BY part")
        .io()?;
    let mut rows = statement.query([ordinal]).io()?;
    let mut hash = Sha256::new();
    let mut cursor = 0;
    while let Some(row) = rows.next().io()? {
        let bytes = read::checked_chunk(row, cursor / CHUNK as u64, length)?;
        hash.update(bytes);
        cursor += bytes.len() as u64;
        if let Some(out) = &mut buffer {
            out.extend_from_slice(bytes);
        }
    }
    let expected = id
        .strip_prefix("sha256:")
        .and_then(crate::parse_sha256_digest);
    if cursor != length || expected != Some(hash.finalize().into()) {
        return Err(invalid("graph blob identity mismatch"));
    }
    Ok(())
}
