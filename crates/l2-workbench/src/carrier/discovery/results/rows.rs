//! Bounded SQLite row, metadata, and BLOB access helpers for discovery result stores

use super::super::model::{DiscoveryCandidate, DiscoveryError, Partition, PartitionSummary};
use super::model::RESULTS_SCHEMA;
use crate::hashing::is_sha256_digest as valid_sha256;
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{error::Error, fmt::Display, io};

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
    Ok(l2_core::hex::encode_hex(&row_digest.finalize()))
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
