//! Optional, sealed report payloads keyed by the ordinal of their Case descriptor

use super::{CHUNK, DiskGraph, Io, Seal, invalid};
use crate::evidence::{
    Case,
    case::payloads::{DESCRIPTOR, Descriptor},
};
use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};
use std::io::{Result, Write};

impl Seal {
    fn package(&mut self, ordinal: usize, length: usize) -> Result<()> {
        if self.blob_limit.is_some() {
            return Err(invalid("external reports require the paged storage policy"));
        }
        self.blob_bytes = self
            .blob_bytes
            .checked_add(length as u64)
            .ok_or_else(|| invalid("report size overflow"))?;
        // The blob section already commits to the descriptor's length and digest
        self.receipts.push_parts(&[
            &(ordinal as u64).to_le_bytes(),
            &(length as u64).to_le_bytes(),
        ])
    }
}

pub(super) fn store(db: &Connection, seal: &mut Seal, case: &Case) -> Result<()> {
    if case.payloads.indices().len() == 0 {
        return Ok(());
    }
    // Creating the side table inside the append transaction also rolls it
    // back on disk exhaustion. Graphs without payloads keep their old schema
    db.execute_batch(
        "CREATE TABLE receipt_chunks(
        blob INTEGER NOT NULL REFERENCES blobs,
        part INTEGER NOT NULL CHECK(part>=0),
        content BLOB NOT NULL CHECK(length(content) BETWEEN 1 AND 65536),
        PRIMARY KEY(blob,part)
    ) WITHOUT ROWID, STRICT;",
    )
    .io()?;
    let mut insert = db
        .prepare("INSERT INTO receipt_chunks VALUES(?1,?2,?3)")
        .io()?;
    for index in case.payloads.indices() {
        let mut part = 0;
        let length = case
            .stream_package(index, |chunk| {
                insert
                    .execute(params![index + 1, part, chunk])
                    .map_err(|_| crate::evidence::EvidenceError::ReceiptStorage)?;
                part += 1;
                Ok(())
            })
            .io()?;
        seal.package(index + 1, length)?;
    }
    Ok(())
}

impl DiskGraph {
    pub(super) fn visit_packages(
        &self,
        seal: &mut Seal,
        expected: &Seal,
        mut case: Option<&mut Case>,
    ) -> Result<()> {
        if !super::schema::contains(&self.db, "receipt_chunks")? {
            return Ok(());
        }
        let mut query = self
            .db
            .prepare("SELECT DISTINCT blob FROM receipt_chunks ORDER BY blob")
            .io()?;
        let mut rows = query.query([]).io()?;
        while let Some(row) = rows.next().io()? {
            let ordinal: usize = row.get(0).io()?;
            if ordinal == 0
                || ordinal as u64 > seal.blobs.count
                || seal.receipts.count >= expected.receipts.count
            {
                return Err(invalid("unknown report payload"));
            }
            let descriptor: Vec<u8> = self
                .db
                .prepare_cached(
                    "SELECT content FROM chunks WHERE blob=?1 AND part=0 AND length(content)=?2",
                )
                .io()?
                .query_row(params![ordinal, DESCRIPTOR], |row| row.get(0))
                .io()?;
            let descriptor = Descriptor::parse(&descriptor).io()?;
            seal.package(ordinal, descriptor.length)?;
            if seal.blob_bytes > expected.blob_bytes {
                return Err(invalid("oversized report payload"));
            }
            if let Some(target) = case.as_deref_mut() {
                let end = target
                    .stage_package_from(descriptor.length, |file| {
                        self.scan_package(ordinal, &descriptor, file)
                    })
                    .io()?;
                target.commit_package(ordinal - 1, end);
            } else {
                self.scan_package(ordinal, &descriptor, &mut std::io::sink())?;
            }
        }
        Ok(())
    }

    // Only canonical publication still needs contiguous source bytes
    pub(in crate::evidence) fn read_package(
        &self,
        index: usize,
        descriptor: &Descriptor<'_>,
    ) -> Result<Vec<u8>> {
        let mut package = descriptor.buffer().io()?;
        self.scan_package(index + 1, descriptor, &mut package)?;
        Ok(package)
    }

    fn scan_package(
        &self,
        ordinal: usize,
        descriptor: &Descriptor<'_>,
        buffer: &mut impl Write,
    ) -> Result<()> {
        let mut query = self
            .db
            .prepare_cached("SELECT part,content FROM receipt_chunks WHERE blob=?1 ORDER BY part")
            .io()?;
        let mut rows = query.query([ordinal]).io()?;
        let mut digest = Sha256::new();
        let mut length = 0;
        while let Some(row) = rows.next().io()? {
            let part: usize = row.get(0).io()?;
            let chunk = row.get_ref(1).io()?.as_blob().io()?;
            if length >= descriptor.length
                || part != length / CHUNK
                || chunk.len() != (descriptor.length - length).min(CHUNK)
            {
                return Err(invalid("invalid report chunk sequence"));
            }
            if part == 0 {
                descriptor.check_header(chunk).io()?;
            }
            digest.update(chunk);
            length += chunk.len();
            buffer.write_all(chunk)?;
        }
        descriptor.authenticate(length, &digest.finalize()).io()
    }
}
