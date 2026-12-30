//! Disk-backed ordering and evidence lookups for one sealed recovery graph

mod unit;

use super::{
    ArtifactCollection, ArtifactGraph, ArtifactSourceContext, CaseArtifactIndex, SelectedOrigin,
    collect_embedded_files, collect_native_case_artifacts, collect_selected_origin,
    export_description,
};
use crate::workbench::artifact_export;
use l2_workbench::{
    evidence::{DiskGraph, EdgeFilter, EvidenceStatus, GraphRead, Node},
    job::{Job, MemoryBudget, MemoryClass},
};
use rusqlite::{Connection, params};
use std::error::Error;
use unit::Unit;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const NATIVE: i64 = 1;
const EMBEDDED: i64 = 2;
const VALIDATE: i64 = 3;

struct Projection<'a> {
    graph: &'a DiskGraph,
    job: Option<&'a Job>,
    db: Connection,
}

pub(in crate::export) fn collect_graph_artifacts_with_context(
    collection: &mut ArtifactCollection,
    graph: &DiskGraph,
    memory: Option<&MemoryBudget>,
    job: Option<&Job>,
    context: &mut impl FnMut(&Node, &dyn ArtifactGraph) -> Result<ArtifactSourceContext>,
) -> Result<()> {
    // Cover the bounded graph page, scratch cache and blob transfer buffers
    let _scratch = memory
        .map(|m| m.try_reserve(MemoryClass::Publication, 3 << 20))
        .transpose()?;
    let index = Projection::build(graph, job)?;
    // Publication order matches the resident implementation across all pages
    index.visit(NATIVE, |id| {
        let unit = Unit::load(&index, id, false, memory)?;
        let mut view = CaseArtifactIndex::new(&unit, memory)?;
        collect_native_case_artifacts(collection, &mut view, memory, context)
    })?;
    index.visit(EMBEDDED, |id| {
        let unit = Unit::load(&index, id, false, memory)?;
        let view = CaseArtifactIndex::new(&unit, memory)?;
        collect_embedded_files(collection, &view, memory, context)
    })?;
    let mut count = validate_artifacts(&index, memory)?;
    // Group on keys alone so even large details never enter a SQLite sort
    // The first selected origin names the file, as in resident publication
    let mut heads = index.db.prepare(
        "SELECT blob FROM selected head
         WHERE id=(SELECT min(id) FROM selected WHERE blob=head.blob)
         ORDER BY id",
    )?;
    let mut origins = index
        .db
        .prepare("SELECT id,blob,name,details,digest FROM selected WHERE blob=?1 ORDER BY id")?;
    let mut groups = heads.query([])?;
    while let Some(group) = groups.next()? {
        let blob: String = group.get(0)?;
        let mut file_name = None;
        let mut rows = origins.query([&blob])?;
        while let Some(row) = rows.next()? {
            index.check()?;
            let (id, name, details) = checked_origin(row)?;
            let unit = Unit::load(&index, id, true, memory)?;
            let mut view = CaseArtifactIndex::new(&unit, memory)?;
            let origin = SelectedOrigin {
                node_id: id,
                file_name: file_name.get_or_insert(name),
                details,
            };
            collect_selected_origin(
                collection,
                &mut view,
                memory,
                context,
                &origin,
                |ancestor| index.member_path(ancestor),
            )?;
            count = count
                .checked_sub(1)
                .ok_or("unexpected artifact projection")?;
        }
    }
    if count != 0 {
        return Err("lost artifact projection".into());
    }
    Ok(())
}

fn validate_artifacts(index: &Projection<'_>, memory: Option<&MemoryBudget>) -> Result<u64> {
    let mut count = 0_u64;
    index.visit(VALIDATE, |id| {
        let unit = Unit::load(index, id, true, memory)?;
        let selected = artifact_export::select_artifacts(&unit, memory)?;
        for artifact in selected.iter() {
            for origin in artifact
                .provenance()
                .iter()
                .filter(|origin| origin.id == id)
            {
                let details = serde_json::to_vec(&artifact.selection_details(origin)?)?;
                let name = artifact.file_name();
                let digest = checksum(id, artifact.sha256(), name, &details);
                index
                    .db
                    .prepare_cached("INSERT INTO selected VALUES(?1,?2,?3,?4,?5)")?
                    .execute(params![id, artifact.sha256(), name, details, digest])?;
                count += 1;
            }
        }
        Ok(())
    })?;

    Ok(count)
}

// Derived records are disposable. Fail publication if any retained origin
// disagrees with the validation pass, including archive ancestors read by ID
fn checked_origin(row: &rusqlite::Row<'_>) -> Result<(u64, String, serde_json::Value)> {
    let id = row.get(0)?;
    let blob: String = row.get(1)?;
    let name: String = row.get(2)?;
    let details: Vec<u8> = row.get(3)?;
    let digest: [u8; 32] = row.get(4)?;
    if checksum(id, &blob, &name, &details) != digest {
        return Err("damaged artifact projection".into());
    }
    Ok((id, name, serde_json::from_slice(&details)?))
}

fn checksum(id: u64, blob: &str, name: &str, details: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::new()
        .chain_update(id.to_be_bytes())
        .chain_update(blob)
        .chain_update(name)
        .chain_update([0])
        .chain_update(details)
        .finalize()
        .into()
}

impl<'a> Projection<'a> {
    fn member_path(&self, id: u64) -> Result<Option<String>> {
        let mut lookup = self
            .db
            .prepare_cached("SELECT id,blob,name,details,digest FROM selected WHERE id=?1")?;
        let mut rows = lookup.query([id])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let (_, _, details) = checked_origin(row)?;
        Ok(details
            .get("archive_path")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned))
    }

    fn check(&self) -> Result<()> {
        if let Some(job) = self.job {
            job.check_cancelled()?;
        }
        Ok(())
    }

    fn build(graph: &'a DiskGraph, job: Option<&'a Job>) -> Result<Self> {
        // SQLite creates and unlinks a private temporary file for an empty
        // filename. Nothing in this disposable index is a restart boundary
        let db = Connection::open("")?;
        db.execute_batch(
            "PRAGMA trusted_schema=OFF;
             PRAGMA cache_size=-512;
             PRAGMA temp_store=FILE;
             PRAGMA journal_mode=OFF;
             PRAGMA synchronous=OFF;
             CREATE TABLE tasks(phase INTEGER, id INTEGER, PRIMARY KEY(phase,id)) WITHOUT ROWID, STRICT;
             CREATE TABLE witnesses(id INTEGER PRIMARY KEY, parent INTEGER, role TEXT, observed INTEGER) STRICT;
             CREATE INDEX by_parent ON witnesses(parent,id);
             CREATE UNIQUE INDEX mapping ON witnesses(parent) WHERE observed=1 AND role='byte_mapping_receipt';
             CREATE TABLE selected(id INTEGER PRIMARY KEY, blob TEXT, name TEXT, details BLOB, digest BLOB) STRICT;
             CREATE INDEX by_blob ON selected(blob,id);
             BEGIN;"
        )?;
        let projection = Self { graph, job, db };
        let mut cursor = 0;
        loop {
            projection.check()?;
            let page = graph.node_page(cursor, 256)?;
            if page.is_empty() {
                break;
            }
            for node in page {
                cursor = node.id;
                projection.index(&node)?;
            }
        }
        Ok(projection)
    }

    fn index(&self, node: &Node) -> Result<()> {
        if export_description(node).is_some() {
            self.schedule(NATIVE, node.id)?;
        }
        if super::scan_embedded(node) {
            self.schedule(EMBEDDED, node.id)?;
        }
        if node.kind == "record_object" {
            self.schedule(VALIDATE, node.id)?;
        }
        let Some((parent, relation)) = witness(node) else {
            return Ok(());
        };
        let observed = self.observed(parent, node.id, relation)?;
        // Signature candidates participate in provenance even when they do
        // not prove a validated extension for the artifact
        if !observed && node.kind != "file_signature_match" {
            return Ok(());
        }
        self.db
            .prepare_cached("INSERT INTO witnesses VALUES(?1,?2,?3,?4)")?
            .execute(params![node.id, parent, node.kind, observed])?;
        match node.kind.as_str() {
            "archive_structure" | "der_structure" => self.schedule(VALIDATE, parent)?,
            "png_structure" | "archive_member" | "png_trailing_data" => {
                self.schedule(VALIDATE, node.id)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn schedule(&self, phase: i64, id: u64) -> Result<()> {
        self.db
            .prepare_cached("INSERT INTO tasks VALUES(?1,?2) ON CONFLICT DO NOTHING")?
            .execute(params![phase, id])?;
        Ok(())
    }

    fn observed(&self, from: u64, to: u64, relation: &str) -> Result<bool> {
        let mut after = 0;
        loop {
            self.check()?;
            let edges = self.graph.edge_page(EdgeFilter::To(to), after, 64)?;
            let Some((cursor, _)) = edges.last() else {
                return Ok(false);
            };
            after = *cursor;
            if edges.iter().any(|(_, e)| {
                e.from == from && e.relation == relation && e.status == EvidenceStatus::Observed
            }) {
                return Ok(true);
            }
        }
    }

    fn visit(&self, phase: i64, mut emit: impl FnMut(u64) -> Result<()>) -> Result<()> {
        let mut statement = self
            .db
            .prepare("SELECT id FROM tasks WHERE phase=?1 ORDER BY id")?;
        let mut rows = statement.query([phase])?;
        while let Some(row) = rows.next()? {
            self.check()?;
            emit(row.get(0)?)?;
        }
        Ok(())
    }
}

fn witness(node: &Node) -> Option<(u64, &'static str)> {
    let (field, relation) = match node.kind.as_str() {
        "file_signature_match" => ("input_node", "contains_signature"),
        "archive_structure" | "der_structure" | "png_structure" => ("input_node", "parsed_as"),
        "archive_member" => ("archive_node", "contains_member"),
        "png_trailing_data" => ("structure_node", "followed_by"),
        "byte_mapping_receipt" if node.details.get("representation")?.as_str()? == "json_blob" => {
            ("output_node", "mapped_by")
        }
        _ => return None,
    };
    Some((node.details.get(field)?.as_u64()?, relation))
}
