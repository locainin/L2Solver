//! Bounded row access and streaming integrity checks for result stores

use super::super::model::{DiscoveryCandidate, DiscoveryIdentity, DiscoveryLimit, PrintableRun};
use super::model::StoredDiscoverySummary;
pub(super) use super::rows::{
    checked_metadata_value, checked_output_digest, decode_metadata, decode_row, invalid_store,
    page_limit, partition_name, partition_summary, put_metadata, read_bounded_payload,
    read_candidate_digest_indexes, sql_byte_limit, store_error, validate_schema, visit_output_blob,
};
use rusqlite::Connection;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::error::Error;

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
    Ok(l2_core::hex::encode_hex(&digest.finalize()))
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

    Ok(l2_core::hex::encode_hex(&digest.finalize()))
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

#[cfg(test)]
#[path = "../../../../tests/carrier/discovery/results/integrity_unit.rs"]
mod tests;
