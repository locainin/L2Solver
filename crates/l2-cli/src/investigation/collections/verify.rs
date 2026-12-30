//! Reconcile the publication without trusting the collector or its summary
//! Capture replay separately checks input associations and discovery coverage

use super::{MAX_BYTES, Result, output::archive};
use crate::input::regular_no_follow;
use l2_workbench::{parse_sha256_digest, sha256, store::IngestReceipt};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{BufRead, BufReader, Read},
    path::Path,
};

pub(super) const MAX_PAYLOAD: u64 = 2 << 30;
pub(super) const MAX_FILES: usize = 65_536;
pub(in crate::investigation) const MAX_LOG: u64 = 4 << 30;
pub(in crate::investigation) const MAX_LINE: u64 = 2 << 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    format: String,
    source: IngestReceipt,
    flows: u64,
    distinct_archives: usize,
    distinct_members: usize,
    distinct_unverified_bodies: Option<usize>,
    #[serde(default)]
    distinct_downloads: usize,
    retained_bytes: u64,
    receipt_count: u64,
    receipts_sha256: String,
    stages: super::ledger::Stages,
    blocked: u64,
    complete: bool,
}

pub(in crate::investigation) fn read(root: &Path, name: &str, max: u64) -> Result<Vec<u8>> {
    crate::input::read_regular_exact(
        regular_no_follow(&root.join(name))?,
        Some(usize::try_from(max)?),
        &format!("collection file {name}"),
    )
}

fn text<'a>(row: &'a Value, field: &str) -> Result<&'a str> {
    row.get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing collection field {field}").into())
}

pub(in crate::investigation) fn valid_digest(hash: &str) -> bool {
    hash.len() == 64 && l2_core::hex::is_lowercase_hex(hash)
}

#[derive(Deserialize)]
struct Block {
    id: i64,
    offset: usize,
    length: usize,
    sha256: String,
    remote_sha256: Option<String>,
}

#[derive(Deserialize)]
struct DatabaseObject {
    status: String,
    table: String,
    object_id: i64,
    length: usize,
    sha256: String,
    commit: u64,
    wal_end: usize,
    blocks: Vec<Block>,
}

// Bound both identifier storage and lookup costs independently of path and key lengths
type Origin = (&'static str, [u8; 32], [u8; 32]);

fn origin(kind: &'static str, name: &str, hash: &str) -> Result<Origin> {
    let digest = parse_sha256_digest(hash).ok_or("invalid collection resource digest")?;
    Ok((kind, Sha256::digest(name.as_bytes()).into(), digest))
}

#[derive(Default)]
struct Associations {
    databases: usize,
    journals: usize,
    decided: bool,
    matched: bool,
}

#[derive(Default)]
struct Ledger {
    flows: u64,
    last_flow: u64,
    transport_packets: u64,
    files: HashSet<String>,
    archives: usize,
    bodies: usize,
    downloads: usize,
    legacy: bool,
    bytes: u64,
    origins: HashSet<Origin>,
    labels: HashMap<[u8; 32], Associations>,
    pending_journals: HashSet<Origin>,
    compressed: u64,
    expansion_left: usize,
}

impl Ledger {
    fn flow(&mut self, row: &Value) -> Result<()> {
        let id = row
            .get("flow")
            .and_then(Value::as_u64)
            .ok_or("missing flow identity")?;
        let count = row
            .get("packets")
            .and_then(Value::as_u64)
            .ok_or("missing flow count")?;
        if id <= self.last_flow
            || count == 0
            || !matches!(
                text(row, "status")?,
                "completed" | "negative" | "inconclusive"
            )
        {
            return Err("duplicate, unordered or invalid flow receipt".into());
        }
        self.last_flow = id;
        self.flows += 1;
        self.transport_packets = self
            .transport_packets
            .checked_add(count)
            .ok_or("packet count overflow")?;
        Ok(())
    }

    fn record(&mut self, stage: &str, row: &Value) -> Result<()> {
        let item = match stage {
            "resource" => {
                let kind = match text(row, "role")? {
                    "wal" => "wal",
                    "database" => "database",
                    _ => return Err("unexpected resource type".into()),
                };
                origin(kind, text(row, "name")?, text(row, "sha256")?)?
            }
            "tar_member" => origin("tar_member", "", text(row, "sha256")?)?,
            "assembly" if text(row, "kind")? == "http" => {
                origin("http", text(row, "key")?, text(row, "sha256")?)?
            }
            "decode" => {
                let transform = row.get("receipt").ok_or("missing transformation")?;
                origin(
                    "decode",
                    text(transform, "input_sha256")?,
                    text(transform, "output_sha256")?,
                )?
            }
            _ => return Ok(()),
        };
        if self.origins.insert(item) && matches!(item.0, "wal" | "database") {
            let counts = self.labels.entry(item.1).or_default();
            if counts.decided {
                return Err("late resource changes journal association".into());
            }
            if item.0 == "wal" {
                counts.journals += 1;
                self.pending_journals.insert(item);
            } else {
                counts.databases += 1;
            }
        }
        if self.origins.len() > MAX_FILES {
            return Err("collection origin budget exceeded".into());
        }
        Ok(())
    }

    fn journal(&mut self, row: &Value) -> Result<()> {
        let blocked = text(row, "status")? == "blocked";
        let detail = if blocked {
            row.get("detail").ok_or("missing WAL limitation")?
        } else {
            row
        };
        let name = text(detail, "name")?;
        let key = origin("wal", name, text(detail, "wal_sha256")?)?;
        if !self.pending_journals.remove(&key) {
            return Err("unexpected or repeated WAL association".into());
        }
        let label = self.labels.get_mut(&key.1).ok_or("missing WAL label")?;
        label.decided = true;
        match (label.databases, label.journals) {
            (1, 1) => {
                let base = origin("database", name, text(row, "database_sha256")?)?;
                if blocked || !self.origins.contains(&base) {
                    return Err("incorrect journal and database pair".into());
                }
                label.matched = true;
            }
            (bases, _) => {
                let expected = if bases == 0 {
                    "missing_database"
                } else {
                    "ambiguous_association"
                };
                if !blocked || text(detail, "reason")? != expected {
                    return Err("unsubstantiated journal association".into());
                }
            }
        }
        Ok(())
    }

    fn check_source(&self, source: &Value, bytes: &[u8], digest: &str) -> Result<()> {
        let Some(object) = source.get("object") else {
            // A different archive digest requires an explicit decode of the assembled response
            let body = text(source, "sha256")?;
            if !self
                .origins
                .contains(&origin("http", text(source, "key")?, body)?)
                || (body != digest && !self.origins.contains(&origin("decode", body, digest)?))
            {
                return Err("invalid response reference".into());
            }
            return Ok(());
        };
        let name = text(source, "name")?;
        let database = text(source, "database_sha256")?;
        let wal = match source.get("wal_sha256") {
            Some(Value::String(w)) => {
                let key = origin("wal", name, w)?;
                if !self.origins.contains(&key)
                    || !self.labels.get(&key.1).is_some_and(|label| label.matched)
                {
                    return Err("journal has no verified database association".into());
                }
                Some(w)
            }
            Some(Value::Null) => None,
            _ => return Err("invalid journal reference".into()),
        };
        let object = DatabaseObject::deserialize(object)?;
        if !self.origins.contains(&origin("database", name, database)?)
            || (object.commit != 0 && wal.is_none())
            || (object.commit == 0) != (object.wal_end == 0)
            || object.status != "completed"
            || object.length != bytes.len()
            || object.sha256 != digest
        {
            return Err("invalid collection database origin".into());
        }
        if object.table == "assets" && object.blocks.is_empty() {
            return Ok(());
        }
        if object.table != "objects" {
            return Err("unrecognized collection database table".into());
        }
        let mut cursor = 0;
        let mut ids = HashSet::new();
        for block in object.blocks {
            if !ids.insert(block.id) || block.offset != cursor || block.length == 0 {
                return Err(
                    format!("invalid block sequence for object {}", object.object_id).into(),
                );
            }
            let end = cursor
                .checked_add(block.length)
                .ok_or("block extent overflow")?;
            let body = bytes.get(cursor..end).ok_or("block exceeds archive")?;
            if block.sha256 != sha256(body) {
                return Err("block bytes disagree with receipt".into());
            }
            if let Some(remote) = block.remote_sha256
                && (remote != block.sha256
                    || !self.origins.contains(&origin("tar_member", "", &remote)?))
            {
                return Err("unsubstantiated remote block".into());
            }
            cursor = end;
        }
        if cursor != bytes.len() {
            return Err("incomplete archive block coverage".into());
        }
        Ok(())
    }

    fn retain(&mut self, name: String, length: usize) -> Result<bool> {
        let fresh = self.files.insert(name);
        if fresh {
            self.bytes += u64::try_from(length)?;
            if self.bytes > MAX_PAYLOAD || self.files.len() > MAX_FILES {
                return Err("collection payload exceeds publication limits".into());
            }
        }
        Ok(fresh)
    }

    fn download(&mut self, root: &Path, row: &Value) -> Result<()> {
        let hash = text(row, "sha256")?;
        let source = row.get("source").ok_or("missing download source")?;
        let length = row
            .get("length")
            .and_then(Value::as_u64)
            .ok_or("missing download length")?;
        if !valid_digest(hash)
            || length > u64::try_from(MAX_BYTES)?
            || text(source, "sha256")? != hash
            || !self
                .origins
                .contains(&origin("http", text(source, "key")?, hash)?)
        {
            return Err("invalid download assembly reference".into());
        }
        let name = format!("{hash}.download");
        // Repeated receipts can cite the same file. Read each unique body once
        if self.retain(name.clone(), usize::try_from(length)?)? {
            let bytes = read(root, &name, length)?;
            if u64::try_from(bytes.len())? != length || sha256(&bytes) != hash {
                return Err("download differs from receipt".into());
            }
            self.downloads += 1;
        } else if regular_no_follow(&root.join(&name))?.metadata()?.len() != length {
            return Err("inconsistent download length".into());
        }
        Ok(())
    }

    fn archive(
        &mut self,
        root: &Path,
        row: &Value,
        next: &mut impl FnMut() -> Result<Option<Value>>,
    ) -> Result<()> {
        let (detail, ext) = match text(row, "status")? {
            "completed" => (row, "zip"),
            "blocked" if !self.legacy => (row.get("detail").ok_or("missing ZIP detail")?, "body"),
            _ => return Err("invalid collection archive receipt".into()),
        };
        let digest = text(detail, "sha256")?;
        if !valid_digest(digest) {
            return Err("invalid collection archive digest".into());
        }
        let name = format!("{digest}.{ext}");
        let bytes = read(root, &name, u64::try_from(MAX_BYTES)?)?;
        self.compressed += u64::try_from(bytes.len())?;
        if self.compressed > MAX_LOG {
            return Err("archive verification work budget exceeded".into());
        }
        let source = detail.get("source").ok_or("missing archive origin")?;
        self.check_source(source, &bytes, digest)?;
        let mut checked = archive::inspect(&bytes, source, &mut self.expansion_left);
        if self.legacy
            && let Some(fields) = checked.receipt.as_object_mut()
        {
            fields.remove("expanded_work_bytes");
        }
        if checked.ext != ext || &checked.receipt != row {
            return Err("archive differs from receipt".into());
        }
        if self.retain(name, bytes.len())? {
            match ext {
                "zip" => self.archives += 1,
                _ => self.bodies += 1,
            }
        }
        // Recheck every ordinal, including omitted entries and the intact
        // neighbors of an invalid member, for each distinct source receipt
        for entry in checked.entries {
            let Some(mut member) = archive::member(digest, entry) else {
                continue;
            };
            if self.legacy
                && let Some(fields) = member.receipt.as_object_mut()
            {
                fields.remove("method");
            }
            if next()?.as_ref() != Some(&member.receipt) {
                return Err("missing or inconsistent collection member receipt".into());
            }
            if let Some((hash, member)) = member.payload {
                let name = format!("{hash}.bin");
                if self.retain(name.clone(), member.len())?
                    && read(root, &name, u64::try_from(member.len())?)? != member
                {
                    return Err("retained member differs from archive".into());
                }
            }
        }
        Ok(())
    }
}

// Return the exact validated report so resuming children never reopen a changed file
pub(super) fn verify(root: &Path) -> Result<Vec<u8>> {
    if !root.symlink_metadata()?.is_dir() {
        return Err("expected a collection directory".into());
    }
    let bytes = read(root, "report.json", 64 << 10)?;
    let report: Report = serde_json::from_slice(&bytes)?;
    let mut log = BufReader::new(regular_no_follow(&root.join("receipts.jsonl"))?);
    let mut ledger = Ledger {
        expansion_left: usize::try_from(MAX_PAYLOAD)?,
        legacy: report.distinct_unverified_bodies.is_none(),
        ..Ledger::default()
    };
    let (mut count, mut total) = (0u64, 0u64);
    let mut stages = super::ledger::Stages::default();
    let mut hasher = Sha256::new();
    let mut line = Vec::new();
    let mut next = || -> Result<Option<Value>> {
        line.clear();
        let n = (&mut log).take(MAX_LINE + 1).read_until(b'\n', &mut line)?;
        if n == 0 {
            return Ok(None);
        }
        total += u64::try_from(n)?;
        if total > MAX_LOG || u64::try_from(n)? > MAX_LINE || line.last() != Some(&b'\n') {
            return Err("oversized or unterminated collection receipt".into());
        }
        hasher.update(&line);
        let row: Value = serde_json::from_slice(&line)?;
        count += 1;
        stages.observe(&row)?;
        Ok(Some(row))
    };
    while let Some(row) = next()? {
        let stage = text(&row, "stage")?;
        match stage {
            "flow" => ledger.flow(&row)?,
            "download" => ledger.download(root, &row)?,
            "wal" => ledger.journal(&row)?,
            "zip_member" => return Err("unexpected collection member receipt".into()),
            "zip" if !ledger.legacy || text(&row, "status")? == "completed" => {
                ledger.archive(root, &row, &mut next)?;
            }
            _ if row.get("status").and_then(Value::as_str) == Some("blocked") => {}
            _ => ledger.record(stage, &row)?,
        }
    }
    let source = report.source;
    if report.format != "l2solver_collections_v1"
        || !source
            .source_id
            .strip_prefix("sha256:")
            .is_some_and(valid_digest)
        || source
            .transport_packets
            .checked_add(source.unsupported_transport_packets)
            != Some(source.packets)
        || !ledger.pending_journals.is_empty()
        || report.flows != ledger.flows
        || source.transport_packets != ledger.transport_packets
        || report.receipt_count != count
        || report.stages != stages
        || report.blocked != stages.count("blocked")
        || report.complete != stages.complete(source.unsupported_transport_packets)
        || report.receipts_sha256 != l2_core::hex::encode_hex(&hasher.finalize())
        || report.distinct_archives != ledger.archives
        || report.distinct_unverified_bodies.unwrap_or(0) != ledger.bodies
        || report.distinct_downloads != ledger.downloads
        || report.distinct_members
            != ledger.files.len() - ledger.archives - ledger.bodies - ledger.downloads
        || report.retained_bytes != ledger.bytes
    {
        return Err("collection summary disagrees with receipts or payloads".into());
    }
    check_inventory(root, ledger.files)?;
    Ok(bytes)
}

fn check_inventory(root: &Path, mut files: HashSet<String>) -> Result<()> {
    files.extend(["report.json".into(), "receipts.jsonl".into()]);
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if !entry.file_type()?.is_file()
            || !files.remove(entry.file_name().to_str().ok_or("invalid filename")?)
        {
            return Err("unexpected collection entry".into());
        }
    }
    if !files.is_empty() {
        return Err("missing collection entries".into());
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../../tests/investigation/collections/verify.rs"]
mod tests;
