//! Publish content by digest with ordered verification and derivation receipts

pub(super) mod archive;

use super::{
    Result,
    parts::event,
    verify::{MAX_FILES, MAX_LOG, MAX_PAYLOAD},
};
use l2_workbench::{sha256, store::IngestReceipt};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{self, BufWriter, Write},
    path::Path,
};

pub(super) struct Package {
    files: usize,
    bytes: u64,
    compressed_left: u64,
    expansion_left: usize,
}

impl Package {
    pub(super) fn open(db: &Connection) -> Result<Self> {
        // Each origin consumes validation work, even for a deduplicated payload
        // Restore from the same committed receipts used for independent verification
        let (compressed, expanded): (u64, u64) = db.query_row(
            "SELECT COALESCE(SUM(COALESCE(body ->> '$.length', body ->> '$.detail.length')),0),
                    COALESCE(SUM(body ->> '$.expanded_work_bytes'),0)
             FROM events WHERE body ->> '$.stage'='zip'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let compressed_left = MAX_LOG
            .checked_sub(compressed)
            .ok_or("archive input budget exceeded")?;
        let expansion_left = usize::try_from(
            MAX_PAYLOAD
                .checked_sub(expanded)
                .ok_or("archive expansion budget exceeded")?,
        )?;
        let (files, bytes) = db.query_row(
            "SELECT COUNT(*), COALESCE(SUM(length(body)),0) FROM outputs",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        Ok(Self {
            files,
            bytes,
            compressed_left,
            expansion_left,
        })
    }

    fn retain(&mut self, db: &Connection, digest: &str, body: &[u8], ext: &str) -> Result<()> {
        let matches: Option<bool> = db
            .query_row(
                "SELECT body=?3 FROM outputs WHERE digest=?1 AND ext=?2",
                params![digest, ext, body],
                |r| r.get(0),
            )
            .optional()?;
        match matches {
            Some(true) => return Ok(()),
            Some(false) => return Err("collection digest refers to changed bytes".into()),
            None => {}
        }
        self.bytes = self
            .bytes
            .checked_add(u64::try_from(body.len())?)
            .filter(|n| *n <= MAX_PAYLOAD)
            .ok_or("collection output exceeds 2 GiB")?;
        if self.files >= MAX_FILES {
            return Err("collection output exceeds 65536 objects".into());
        }
        db.execute(
            "INSERT INTO outputs VALUES(?1,?2,?3)",
            params![digest, ext, body],
        )?;
        self.files += 1;
        Ok(())
    }

    pub(super) fn download(&mut self, db: &Connection, bytes: &[u8], source: &Value) -> Result<()> {
        let digest = sha256(bytes);
        self.retain(db, &digest, bytes, "download")?;
        event(
            db,
            &json!({"stage":"download","status":"completed","source":source,
            "sha256":digest,"length":bytes.len()}),
        )
    }

    pub(super) fn zip(&mut self, db: &Connection, bytes: &[u8], source: &Value) -> Result<()> {
        self.compressed_left = self
            .compressed_left
            .checked_sub(u64::try_from(bytes.len())?)
            .ok_or("archive input budget exceeded")?;
        let checked = archive::inspect(bytes, source, &mut self.expansion_left);
        self.retain(db, &checked.digest, bytes, checked.ext)?;
        event(db, &checked.receipt)?;
        for entry in checked.entries {
            // Retain independently verified neighbors even in a damaged archive
            if let Some(member) = archive::member(&checked.digest, entry) {
                if let Some((hash, content)) = member.payload {
                    self.retain(db, &hash, &content, "bin")?;
                }
                event(db, &member.receipt)?;
            }
        }
        Ok(())
    }

    pub(super) fn finish(
        self,
        db: &Connection,
        root: &Path,
        source: &IngestReceipt,
        flows: u64,
    ) -> Result<Value> {
        // Publishing is replayable. Final names never contain archive member paths
        // Count each distinct object exactly where it is written. During
        // recovery only total file and byte budgets need to be restored
        let (mut archives, mut members, mut bodies, mut downloads) =
            (0usize, 0usize, 0usize, 0usize);
        let mut outputs = db.prepare("SELECT digest,ext,body FROM outputs ORDER BY rowid")?;
        let mut rows = outputs.query([])?;
        while let Some(row) = rows.next()? {
            let digest = row.get_ref(0)?.as_str()?;
            let ext = row.get_ref(1)?.as_str()?;
            let bytes = row.get_ref(2)?.as_blob()?;
            if sha256(bytes) != digest {
                return Err("collection output changed before publication".into());
            }
            match ext {
                "zip" => archives += 1,
                "bin" => members += 1,
                "body" => bodies += 1,
                "download" => downloads += 1,
                _ => return Err("collection output changed before publication".into()),
            }
            File::create_new(root.join(format!("{digest}.{ext}")))?.write_all(bytes)?;
        }
        let mut file = BufWriter::new(File::create_new(root.join("receipts.jsonl"))?);
        let mut receipts = 0u64;
        let mut stages = super::ledger::Stages::default();
        let digest = super::journal::visit_receipts(db, |line| {
            stages.observe(&serde_json::from_str(line)?)?;
            receipts += 1;
            writeln!(file, "{line}")?;
            Ok(())
        })?;
        file.flush()?;
        let summary = json!({
            "format":"l2solver_collections_v1", "source":source, "flows":flows,
            "distinct_archives":archives, "distinct_members":members,
            "distinct_unverified_bodies":bodies,"distinct_downloads":downloads,
            "retained_bytes":self.bytes, "receipt_count":receipts, "receipts_sha256":digest,
            "stages":stages, "blocked":stages.count("blocked"),
            "complete":stages.complete(source.unsupported_transport_packets)
        });
        serde_json::to_writer(File::create_new(root.join("report.json"))?, &summary)?;
        Ok(summary)
    }
}

pub(in crate::investigation) fn compare(reference: &Path, package: &Path) -> Result<()> {
    if !package.symlink_metadata()?.is_dir() {
        return Err("expected a collection directory".into());
    }
    for entry in fs::read_dir(reference)? {
        let entry = entry?;
        let mut original = File::open(entry.path())?;
        let mut copy = crate::input::regular_no_follow(&package.join(entry.file_name()))?;
        if hash(&mut original)? != hash(&mut copy)? {
            return Err("collection differs from replay".into());
        }
    }
    for entry in fs::read_dir(package)? {
        if !reference.join(entry?.file_name()).try_exists()? {
            return Err("unrecognized collection entry".into());
        }
    }
    Ok(())
}

fn hash(file: &mut impl io::Read) -> io::Result<(u64, String)> {
    crate::input::hash_reader(
        file,
        u64::MAX,
        || io::Error::other("file too large"),
        || Ok(()),
    )
}
