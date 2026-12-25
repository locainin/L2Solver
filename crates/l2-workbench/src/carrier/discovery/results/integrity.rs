//! Bounded row access and streaming integrity checks for result stores

use super::super::model::{
    DiscoveryCandidate, DiscoveryError, DiscoveryIdentity, DiscoveryLimit, Partition,
    PartitionSummary, PrintableRun,
};
use super::model::{RESULTS_SCHEMA, StoredDiscoverySummary};
use crate::hashing::is_sha256_digest as valid_sha256;
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{error::Error, fmt::Display, io};

#[derive(Serialize)]
struct DigestSummary<'a> {
    schema_version: u32,
    plan_sha256: &'a str,
    identity: &'a DiscoveryIdentity,
    sample_receipt_count: usize,
    omitted_empty_sample_ids: &'a [u64],
    parameter_space_size: usize,
    input_bytes: usize,
    input_budget_bytes: usize,
    attempted_parameters: usize,
    attempted_transforms: usize,
    work_bytes: usize,
    work_budget_bytes: usize,
    candidate_budget: usize,
    output_bytes: u64,
    output_budget_bytes: u64,
    disk_budget_bytes: u64,
    candidate_count: usize,
    printable_run_count: usize,
    enumeration_complete: bool,
    limits: &'a [DiscoveryLimit],
}

fn init_content_digest(
    connection: &Connection,
    summary: &StoredDiscoverySummary,
    max_record_bytes: u64,
) -> Result<Sha256, Box<dyn Error>> {
    let summary_bytes = serde_json::to_vec(&DigestSummary {
        schema_version: summary.schema_version,
        plan_sha256: &summary.plan_sha256,
        identity: &summary.identity,
        sample_receipt_count: summary.sample_receipt_count,
        omitted_empty_sample_ids: &summary.omitted_empty_sample_ids,
        parameter_space_size: summary.parameter_space_size,
        input_bytes: summary.input_bytes,
        input_budget_bytes: summary.input_budget_bytes,
        attempted_parameters: summary.attempted_parameters,
        attempted_transforms: summary.attempted_transforms,
        work_bytes: summary.work_bytes,
        work_budget_bytes: summary.work_budget_bytes,
        candidate_budget: summary.candidate_budget,
        output_bytes: summary.output_bytes,
        output_budget_bytes: summary.output_budget_bytes,
        disk_budget_bytes: summary.disk_budget_bytes,
        candidate_count: summary.candidate_count,
        printable_run_count: summary.printable_run_count,
        enumeration_complete: summary.enumeration_complete,
        limits: &summary.limits,
    })?;
    let mut digest = Sha256::new();
    digest.update(b"l2solver-carrier-discovery-results-v1\0");
    digest.update(summary_bytes);
    digest.update(checked_metadata_value(connection, "plan", max_record_bytes)?.as_bytes());
    Ok(digest)
}

/// Full verification digest reading and re-hashing every stored payload and index column
///
/// Preserves the exact `l2solver-carrier-discovery-results-v1` digest byte stream for
/// compatibility with existing v1 stores while authenticating index columns against their
/// SHA-256-verified JSON receipts
pub(super) fn content_digest(
    connection: &Connection,
    summary: &StoredDiscoverySummary,
    max_record_bytes: u64,
) -> Result<String, Box<dyn Error>> {
    let mut digest = init_content_digest(connection, summary, max_record_bytes)?;
    digest_sample_receipt_rows(connection, max_record_bytes, &mut digest)?;
    digest_candidate_rows(connection, max_record_bytes, &mut digest)?;
    digest_printable_run_rows(connection, max_record_bytes, &mut digest)?;
    digest_output_rows(connection, &mut digest)?;
    Ok(format!("{:x}", digest.finalize()))
}

/// Index-only digest for `StoreWriter::finish` inside its exclusive write transaction
///
/// Produces the exact same digest as [`content_digest`] without re-reading or re-hashing
/// payload JSON text or output BLOBs that the writer just hashed and inserted
pub(super) fn writer_content_digest(
    connection: &Connection,
    summary: &StoredDiscoverySummary,
    max_record_bytes: u64,
) -> Result<String, Box<dyn Error>> {
    let mut digest = init_content_digest(connection, summary, max_record_bytes)?;

    digest.update(b"sample_receipts");
    {
        let mut statement = connection
            .prepare("SELECT sample_id, payload_sha256 FROM sample_receipts ORDER BY sample_id")?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let id = row.get::<_, i64>(0)?;
            let stored_digest = row.get_ref(1)?.as_str()?;
            digest.update(u64::try_from(id)?.to_le_bytes());
            digest.update(stored_digest.as_bytes());
        }
    }

    digest.update(b"candidates");
    {
        let mut statement = connection.prepare(
            "SELECT candidate_id, payload_sha256, discovery_sha256, control_sha256 \
             FROM candidates ORDER BY candidate_id",
        )?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let id = row.get::<_, i64>(0)?;
            let stored_digest = row.get_ref(1)?.as_str()?;
            let discovery_digest = row.get_ref(2)?.as_str_or_null()?;
            let control_digest = row.get_ref(3)?.as_str_or_null()?;
            digest.update(u64::try_from(id)?.to_le_bytes());
            digest.update(stored_digest.as_bytes());
            if let Some(value) = discovery_digest {
                digest.update(value.as_bytes());
            }
            if let Some(value) = control_digest {
                digest.update(value.as_bytes());
            }
        }
    }

    digest.update(b"printable_runs");
    {
        let mut statement = connection
            .prepare("SELECT run_id, payload_sha256 FROM printable_runs ORDER BY run_id")?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let id = row.get::<_, i64>(0)?;
            let stored_digest = row.get_ref(1)?.as_str()?;
            digest.update(u64::try_from(id)?.to_le_bytes());
            digest.update(stored_digest.as_bytes());
        }
    }

    digest.update(b"outputs");
    {
        let mut statement = connection.prepare(
            "SELECT candidate_id, partition, unit_index, payload_sha256 \
             FROM outputs ORDER BY candidate_id, partition, unit_index",
        )?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let candidate_id = row.get::<_, usize>(0)?;
            let partition = row.get_ref(1)?.as_str()?;
            let unit_index = row.get::<_, usize>(2)?;
            let stored_digest = row.get_ref(3)?.as_str()?;
            digest.update(u64::try_from(candidate_id)?.to_le_bytes());
            digest.update(partition.as_bytes());
            digest.update(u64::try_from(unit_index)?.to_le_bytes());
            digest.update(stored_digest.as_bytes());
        }
    }

    Ok(format!("{:x}", digest.finalize()))
}

pub(super) fn sql_byte_limit(limit: u64) -> i64 {
    i64::try_from(limit).unwrap_or(i64::MAX)
}

pub(super) fn read_bounded_payload(
    row: &Row<'_>,
    payload_len_col: usize,
    digest_len_col: usize,
    payload_col: usize,
    digest_col: usize,
    max_record_bytes: u64,
) -> Result<(String, String), Box<dyn Error>> {
    let payload_length = row.get::<_, u64>(payload_len_col)?;
    let digest_length = row.get::<_, Option<u64>>(digest_len_col)?;
    if payload_length > max_record_bytes {
        return Err(invalid_store("stored result record exceeds reader limit"));
    }
    if digest_length != Some(64) {
        return Err(invalid_store(
            "stored result row digest has an invalid length",
        ));
    }
    let payload: String = row
        .get::<_, Option<String>>(payload_col)?
        .ok_or_else(|| invalid_store("stored result record exceeds reader limit"))?;
    let digest: String = row
        .get::<_, Option<String>>(digest_col)?
        .ok_or_else(|| invalid_store("stored result row digest has an invalid length"))?;
    if u64::try_from(payload.len())? != payload_length || !valid_sha256(&digest) {
        return Err(invalid_store("stored result row identity is invalid"));
    }
    Ok((payload, digest))
}

pub(super) fn read_candidate_digest_indexes(
    row: &Row<'_>,
    disc_len_col: usize,
    disc_col: usize,
    ctrl_len_col: usize,
    ctrl_col: usize,
) -> Result<(Option<String>, Option<String>), Box<dyn Error>> {
    let disc_len = row.get::<_, Option<u64>>(disc_len_col)?;
    let ctrl_len = row.get::<_, Option<u64>>(ctrl_len_col)?;
    if disc_len.is_some_and(|length| length != 64) || ctrl_len.is_some_and(|length| length != 64) {
        return Err(invalid_store(
            "candidate output digest index has an invalid length",
        ));
    }
    let discovery_digest: Option<String> = row.get(disc_col)?;
    let control_digest: Option<String> = row.get(ctrl_col)?;
    if discovery_digest
        .as_deref()
        .is_some_and(|digest| !valid_sha256(digest))
        || control_digest
            .as_deref()
            .is_some_and(|digest| !valid_sha256(digest))
    {
        return Err(invalid_store("candidate output digest index is invalid"));
    }
    Ok((discovery_digest, control_digest))
}

fn digest_sample_receipt_rows(
    connection: &Connection,
    max_record_bytes: u64,
    digest: &mut Sha256,
) -> Result<(), Box<dyn Error>> {
    let mut statement = connection.prepare(
        "SELECT sample_id, \
                length(CAST(payload AS BLOB)), \
                length(CAST(payload_sha256 AS BLOB)), \
                CASE WHEN length(CAST(payload AS BLOB)) <= ?1 THEN payload ELSE NULL END, \
                CASE WHEN length(CAST(payload_sha256 AS BLOB)) = 64 THEN payload_sha256 ELSE NULL END \
         FROM sample_receipts ORDER BY sample_id",
    )?;
    let mut rows = statement.query([sql_byte_limit(max_record_bytes)])?;
    digest.update(b"sample_receipts");
    while let Some(row) = rows.next()? {
        let id = row.get::<_, i64>(0)?;
        let (payload, stored_digest) = read_bounded_payload(row, 1, 2, 3, 4, max_record_bytes)?;
        if crate::sha256(payload.as_bytes()) != stored_digest {
            return Err(invalid_store("stored result row digest does not match"));
        }
        digest.update(u64::try_from(id)?.to_le_bytes());
        digest.update(stored_digest.as_bytes());
    }
    Ok(())
}

fn digest_candidate_rows(
    connection: &Connection,
    max_record_bytes: u64,
    digest: &mut Sha256,
) -> Result<(), Box<dyn Error>> {
    let mut statement = connection.prepare(
        "SELECT candidate_id, \
                length(CAST(payload AS BLOB)), \
                length(CAST(payload_sha256 AS BLOB)), \
                CASE WHEN length(CAST(payload AS BLOB)) <= ?1 THEN payload ELSE NULL END, \
                CASE WHEN length(CAST(payload_sha256 AS BLOB)) = 64 THEN payload_sha256 ELSE NULL END, \
                length(CAST(discovery_sha256 AS BLOB)), \
                CASE WHEN length(CAST(discovery_sha256 AS BLOB)) = 64 THEN discovery_sha256 ELSE NULL END, \
                length(CAST(control_sha256 AS BLOB)), \
                CASE WHEN length(CAST(control_sha256 AS BLOB)) = 64 THEN control_sha256 ELSE NULL END \
         FROM candidates ORDER BY candidate_id",
    )?;
    let mut rows = statement.query([sql_byte_limit(max_record_bytes)])?;
    digest.update(b"candidates");
    while let Some(row) = rows.next()? {
        let id = row.get::<_, i64>(0)?;
        let (payload, stored_digest) = read_bounded_payload(row, 1, 2, 3, 4, max_record_bytes)?;
        let (discovery_digest, control_digest) = read_candidate_digest_indexes(row, 5, 6, 7, 8)?;
        if crate::sha256(payload.as_bytes()) != stored_digest {
            return Err(invalid_store("stored candidate row digest does not match"));
        }
        let candidate: DiscoveryCandidate = serde_json::from_str(&payload)?;
        if discovery_digest
            != candidate
                .discovery
                .as_ref()
                .and_then(|summary| summary.output_sha256.clone())
            || control_digest
                != candidate
                    .control
                    .as_ref()
                    .and_then(|summary| summary.output_sha256.clone())
        {
            return Err(invalid_store(
                "candidate output digest index does not match its receipt",
            ));
        }
        digest.update(u64::try_from(id)?.to_le_bytes());
        digest.update(stored_digest.as_bytes());
        if let Some(value) = discovery_digest {
            digest.update(value.as_bytes());
        }
        if let Some(value) = control_digest {
            digest.update(value.as_bytes());
        }
    }
    Ok(())
}

fn digest_printable_run_rows(
    connection: &Connection,
    max_record_bytes: u64,
    digest: &mut Sha256,
) -> Result<(), Box<dyn Error>> {
    let mut statement = connection.prepare(
        "SELECT run_id, candidate_id, partition, \
                length(CAST(payload AS BLOB)), \
                length(CAST(payload_sha256 AS BLOB)), \
                CASE WHEN length(CAST(payload AS BLOB)) <= ?1 THEN payload ELSE NULL END, \
                CASE WHEN length(CAST(payload_sha256 AS BLOB)) = 64 THEN payload_sha256 ELSE NULL END \
         FROM printable_runs ORDER BY run_id",
    )?;
    let mut rows = statement.query([sql_byte_limit(max_record_bytes)])?;
    digest.update(b"printable_runs");
    while let Some(row) = rows.next()? {
        let id = row.get::<_, i64>(0)?;
        let candidate_id = row.get::<_, i64>(1)?;
        let partition = row.get_ref(2)?.as_str()?;
        if !matches!(partition, "discovery" | "control") {
            return Err(invalid_store("stored printable-run partition is invalid"));
        }
        let (payload, stored_digest) = read_bounded_payload(row, 3, 4, 5, 6, max_record_bytes)?;
        if crate::sha256(payload.as_bytes()) != stored_digest {
            return Err(invalid_store("stored result row digest does not match"));
        }
        let run: PrintableRun = serde_json::from_str(&payload)?;
        if run.run_id != usize::try_from(id)?
            || run.candidate_id != usize::try_from(candidate_id)?
            || partition_name(run.partition) != partition
        {
            return Err(invalid_store(
                "printable-run index columns do not match its receipt",
            ));
        }
        digest.update(u64::try_from(id)?.to_le_bytes());
        digest.update(stored_digest.as_bytes());
    }
    Ok(())
}

fn digest_output_rows(connection: &Connection, digest: &mut Sha256) -> Result<(), Box<dyn Error>> {
    let mut statement = connection.prepare(
        "SELECT rowid, candidate_id, partition, unit_index, length(payload), payload_sha256 \
         FROM outputs ORDER BY candidate_id, partition, unit_index",
    )?;
    let mut rows = statement.query([])?;
    digest.update(b"outputs");
    let mut buffer = vec![0; 64 * 1024];
    while let Some(row) = rows.next()? {
        let row_id = row.get::<_, i64>(0)?;
        let candidate_id = row.get::<_, usize>(1)?;
        let partition = row.get_ref(2)?.as_str()?;
        if !matches!(partition, "discovery" | "control") {
            return Err(invalid_store("stored output partition is invalid"));
        }
        let unit_index = row.get::<_, usize>(3)?;
        let length = row.get::<_, u64>(4)?;
        let stored_digest = checked_output_digest(row.get_ref(5)?)?;
        let actual_digest = visit_output_blob(connection, row_id, length, &mut buffer, |_| Ok(()))?;
        if actual_digest != stored_digest {
            return Err(invalid_store("stored output row digest does not match"));
        }
        digest.update(u64::try_from(candidate_id)?.to_le_bytes());
        digest.update(partition.as_bytes());
        digest.update(u64::try_from(unit_index)?.to_le_bytes());
        digest.update(stored_digest.as_bytes());
    }
    Ok(())
}

pub(super) fn validate_schema(
    connection: &Connection,
    max_record_bytes: u64,
) -> Result<(), Box<dyn Error>> {
    let version = checked_metadata_value(connection, "schema_version", max_record_bytes)?;
    if version != RESULTS_SCHEMA.to_string() {
        return Err(invalid_store("unsupported result store schema"));
    }
    Ok(())
}

pub(super) fn checked_metadata_value(
    connection: &Connection,
    key: &str,
    max_record_bytes: u64,
) -> Result<String, Box<dyn Error>> {
    let (length, value): (u64, Option<String>) = connection
        .query_row(
            "SELECT length(CAST(value AS BLOB)), \
                    CASE WHEN length(CAST(value AS BLOB)) <= ?2 THEN value ELSE NULL END \
             FROM metadata WHERE key = ?1",
            params![key, sql_byte_limit(max_record_bytes)],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or_else(|| invalid_store("required result metadata is missing"))?;
    if length > max_record_bytes {
        return Err(invalid_store(
            "stored result metadata record exceeds reader limit",
        ));
    }
    let value =
        value.ok_or_else(|| invalid_store("stored result metadata record exceeds reader limit"))?;
    if u64::try_from(value.len())? != length {
        return Err(invalid_store("stored result metadata length changed"));
    }
    Ok(value)
}

pub(super) fn checked_output_digest(
    value: rusqlite::types::ValueRef<'_>,
) -> Result<String, Box<dyn Error>> {
    let digest = value.as_str()?;
    if !valid_sha256(digest) {
        return Err(invalid_store(
            "stored output digest has an invalid identity",
        ));
    }
    Ok(digest.to_owned())
}

pub(super) fn visit_output_blob(
    connection: &Connection,
    row_id: i64,
    expected_length: u64,
    buffer: &mut [u8],
    mut visit: impl FnMut(&[u8]) -> Result<(), Box<dyn Error>>,
) -> Result<String, Box<dyn Error>> {
    if buffer.is_empty() {
        return Err(invalid_store("output reader buffer must be nonempty"));
    }
    let mut blob = connection.blob_open("main", "outputs", "payload", row_id, true)?;
    if u64::try_from(blob.size())? != expected_length {
        return Err(invalid_store(
            "stored output length changed inside its snapshot",
        ));
    }
    let mut row_digest = Sha256::new();
    let mut consumed = 0_u64;
    loop {
        let count = io::Read::read(&mut blob, buffer)?;
        if count == 0 {
            break;
        }
        let chunk = buffer
            .get(..count)
            .ok_or_else(|| invalid_store("output reader returned an invalid byte count"))?;
        consumed = consumed
            .checked_add(u64::try_from(count)?)
            .ok_or_else(|| invalid_store("stored output byte count overflowed"))?;
        row_digest.update(chunk);
        visit(chunk)?;
    }
    blob.close()?;
    if consumed != expected_length {
        return Err(invalid_store("stored output bytes are truncated"));
    }
    Ok(format!("{:x}", row_digest.finalize()))
}

pub(super) fn put_metadata<T: Serialize>(
    connection: &Connection,
    key: &str,
    value: &T,
) -> Result<(), Box<dyn Error>> {
    let value = serde_json::to_string(value)?;
    connection.execute(
        "INSERT INTO metadata(key, value) VALUES(?1, ?2) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

pub(super) fn decode_metadata<T: DeserializeOwned>(
    connection: &Connection,
    key: &str,
    max_record_bytes: u64,
) -> Result<T, Box<dyn Error>> {
    Ok(serde_json::from_str(&checked_metadata_value(
        connection,
        key,
        max_record_bytes,
    )?)?)
}

pub(super) fn decode_row<T: DeserializeOwned>(
    payload: &str,
    digest: &str,
) -> Result<T, Box<dyn Error>> {
    if crate::sha256(payload.as_bytes()) != digest {
        return Err(invalid_store("stored result row digest does not match"));
    }
    Ok(serde_json::from_str(payload)?)
}

pub(super) fn page_limit(limit: usize) -> Result<i64, Box<dyn Error>> {
    if limit == 0 {
        return Err(invalid_store("result page size must be positive"));
    }
    Ok(i64::try_from(limit)?)
}

pub(super) const fn partition_name(partition: Partition) -> &'static str {
    match partition {
        Partition::Discovery => "discovery",
        Partition::Control => "control",
    }
}

pub(super) const fn partition_summary(
    candidate: &DiscoveryCandidate,
    partition: Partition,
) -> Option<&PartitionSummary> {
    match partition {
        Partition::Discovery => candidate.discovery.as_ref(),
        Partition::Control => candidate.control.as_ref(),
    }
}

pub(super) fn invalid_store(message: &str) -> Box<dyn Error> {
    io::Error::new(io::ErrorKind::InvalidData, message).into()
}

pub(super) fn store_error(error: impl Display) -> DiscoveryError {
    DiscoveryError::ResultStore(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::super::{
        DiscoveryResultStore, StoreOptions, discover_samples_to_store, model::RESULTS_FILE,
    };
    use crate::{
        carrier::{
            Ambiguity,
            discovery::{DiscoveryMapping, DiscoveryPlan, DiscoverySample, ResetMode, SampleOrder},
        },
        derivation::BitRemainder,
        evidence::SourceRange,
    };
    use rusqlite::{Connection, OpenFlags};

    fn make_store_with_printable_runs() -> Result<tempfile::TempDir, Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        // Pack ASCII text into the phase-0 bit plane (8 input bytes per output byte)
        let mut bytes = Vec::new();
        for ch in b"PRINTABLE_TEST" {
            for bit in (0..8).rev() {
                bytes.push(if (ch >> bit) & 1 != 0 { 0x80 } else { 0x00 });
            }
        }
        let sample = DiscoverySample {
            id: 1,
            session_id: 1,
            sequence: 1,
            source_scope: "scope".to_owned(),
            direction: "dir".to_owned(),
            local_identity: "local".to_owned(),
            bytes: &bytes,
            mappings: vec![DiscoveryMapping {
                offset: 0,
                range: SourceRange {
                    source: format!("sha256:{}", crate::sha256(&bytes)),
                    packet: Some(1),
                    offset: 0,
                    length: bytes.len() as u64,
                },
            }],
            ambiguity: Ambiguity::None,
        };
        let plan = DiscoveryPlan {
            widths: vec![8],
            phases: vec![0, 7],
            start_offsets: vec![0],
            reset_modes: vec![ResetMode::PerSample],
            sample_orders: vec![SampleOrder::InputOrder],
            remainder: BitRemainder::Drop,
            constraints: Vec::new(),
            max_input_bytes: 4096,
            max_work_bytes: 1024 * 1024,
            max_candidates: 4,
            minimum_printable_run_bytes: 4,
            max_report_bytes: 64 * 1024,
        };
        let opts = StoreOptions {
            max_output_bytes: 1024 * 1024,
            max_disk_bytes: 2 * 1024 * 1024,
        };
        let summary = discover_samples_to_store(&[sample], &plan, dir.path(), opts)?;
        assert!(summary.printable_run_count > 0);
        Ok(dir)
    }

    #[test]
    fn tampered_printable_run_index_columns_are_rejected_on_open()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = make_store_with_printable_runs()?;
        let db = Connection::open_with_flags(
            dir.path().join(RESULTS_FILE),
            OpenFlags::SQLITE_OPEN_READ_WRITE,
        )?;
        // Tamper candidate_id index column while leaving payload and payload_sha256 intact
        db.execute(
            "UPDATE printable_runs SET candidate_id = 999 WHERE run_id = 0",
            [],
        )?;
        drop(db);
        assert!(DiscoveryResultStore::open(dir.path(), 2 * 1024 * 1024).is_err());

        let dir2 = make_store_with_printable_runs()?;
        let db2 = Connection::open_with_flags(
            dir2.path().join(RESULTS_FILE),
            OpenFlags::SQLITE_OPEN_READ_WRITE,
        )?;
        // Tamper partition index column while leaving payload and payload_sha256 intact
        db2.execute(
            "UPDATE printable_runs SET partition = 'control' WHERE run_id = 0",
            [],
        )?;
        drop(db2);
        assert!(DiscoveryResultStore::open(dir2.path(), 2 * 1024 * 1024).is_err());
        Ok(())
    }

    fn legacy_v1_table_digests(
        db: &Connection,
        legacy: &mut sha2::Sha256,
    ) -> Result<(), Box<dyn std::error::Error>> {
        use sha2::Digest;

        legacy.update(b"sample_receipts");
        {
            let mut stmt = db.prepare(
                "SELECT sample_id, payload_sha256 FROM sample_receipts ORDER BY sample_id",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                legacy.update(u64::try_from(row.get::<_, i64>(0)?)?.to_le_bytes());
                legacy.update(row.get_ref(1)?.as_str()?.as_bytes());
            }
        }
        legacy.update(b"candidates");
        {
            let mut stmt = db.prepare(
                "SELECT candidate_id, payload_sha256, discovery_sha256, control_sha256 \
                 FROM candidates ORDER BY candidate_id",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                legacy.update(u64::try_from(row.get::<_, i64>(0)?)?.to_le_bytes());
                legacy.update(row.get_ref(1)?.as_str()?.as_bytes());
                if let Some(value) = row.get_ref(2)?.as_str_or_null()? {
                    legacy.update(value.as_bytes());
                }
                if let Some(value) = row.get_ref(3)?.as_str_or_null()? {
                    legacy.update(value.as_bytes());
                }
            }
        }
        legacy.update(b"printable_runs");
        {
            let mut stmt =
                db.prepare("SELECT run_id, payload_sha256 FROM printable_runs ORDER BY run_id")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                legacy.update(u64::try_from(row.get::<_, i64>(0)?)?.to_le_bytes());
                legacy.update(row.get_ref(1)?.as_str()?.as_bytes());
            }
        }
        legacy.update(b"outputs");
        {
            let mut stmt = db.prepare(
                "SELECT candidate_id, partition, unit_index, payload_sha256 \
                 FROM outputs ORDER BY candidate_id, partition, unit_index",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                legacy.update(u64::try_from(row.get::<_, usize>(0)?)?.to_le_bytes());
                legacy.update(row.get_ref(1)?.as_str()?.as_bytes());
                legacy.update(u64::try_from(row.get::<_, usize>(2)?)?.to_le_bytes());
                legacy.update(row.get_ref(3)?.as_str()?.as_bytes());
            }
        }
        Ok(())
    }

    #[test]
    fn v1_content_digest_matches_legacy_hash_format() -> Result<(), Box<dyn std::error::Error>> {
        use sha2::{Digest, Sha256};

        let dir = make_store_with_printable_runs()?;
        let store = DiscoveryResultStore::open(dir.path(), 2 * 1024 * 1024)?;
        let summary = store.summary();
        let db = Connection::open_with_flags(
            dir.path().join(RESULTS_FILE),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let summary_bytes = serde_json::to_vec(&super::DigestSummary {
            schema_version: summary.schema_version,
            plan_sha256: &summary.plan_sha256,
            identity: &summary.identity,
            sample_receipt_count: summary.sample_receipt_count,
            omitted_empty_sample_ids: &summary.omitted_empty_sample_ids,
            parameter_space_size: summary.parameter_space_size,
            input_bytes: summary.input_bytes,
            input_budget_bytes: summary.input_budget_bytes,
            attempted_parameters: summary.attempted_parameters,
            attempted_transforms: summary.attempted_transforms,
            work_bytes: summary.work_bytes,
            work_budget_bytes: summary.work_budget_bytes,
            candidate_budget: summary.candidate_budget,
            output_bytes: summary.output_bytes,
            output_budget_bytes: summary.output_budget_bytes,
            disk_budget_bytes: summary.disk_budget_bytes,
            candidate_count: summary.candidate_count,
            printable_run_count: summary.printable_run_count,
            enumeration_complete: summary.enumeration_complete,
            limits: &summary.limits,
        })?;
        let plan: String =
            db.query_row("SELECT value FROM metadata WHERE key = 'plan'", [], |row| {
                row.get(0)
            })?;
        let mut legacy = Sha256::new();
        legacy.update(b"l2solver-carrier-discovery-results-v1\0");
        legacy.update(summary_bytes);
        legacy.update(plan.as_bytes());
        legacy_v1_table_digests(&db, &mut legacy)?;
        assert_eq!(format!("{:x}", legacy.finalize()), summary.result_sha256);
        Ok(())
    }
}
