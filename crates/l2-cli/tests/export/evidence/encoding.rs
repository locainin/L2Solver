use super::super::evidence::SIDECAR_FILE_NAME;
use super::support::{
    assert_receipt_case, case_with_receipt, read_sidecar, read_sidecar_bytes, sidecar_with_budget,
};
use flate2::read::MultiGzDecoder;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    error::Error,
    fs,
    io::{Cursor, Read},
};

#[test]
fn receipt_payload_edges_and_local_node_ids_are_retained_per_case() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let mut sidecar = sidecar_with_budget(temporary.path(), 1_000_000)?;
    let first = case_with_receipt(b"private artifact payload")?;
    let second = case_with_receipt(b"private artifact payload")?;
    let first_result = sidecar.record_case(&first, &json!({"kind": "flow", "flow_id": 1}))?;
    let second_result = sidecar.record_case(&second, &json!({"kind": "flow", "flow_id": 2}))?;
    let records = read_sidecar(&temporary.path().join(SIDECAR_FILE_NAME))?;

    assert_ne!(first_result.case_id, second_result.case_id);
    assert_eq!(records.len(), 2);
    for record in &records {
        assert_receipt_case(record)?;
    }
    let encoded = String::from_utf8(read_sidecar_bytes(
        &temporary.path().join(SIDECAR_FILE_NAME),
    )?)?;
    assert!(!encoded.contains("private artifact payload"));
    assert!(!encoded.contains("cHJpdmF0ZSBhcnRpZmFjdCBwYXlsb2Fk"));
    Ok(())
}

#[test]
fn sidecar_writes_versioned_normalized_records_with_decodable_receipts()
-> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let mut sidecar = sidecar_with_budget(temporary.path(), 1_000_000)?;
    let case = case_with_receipt(b"normalized source")?;
    sidecar.record_case(&case, &json!({"kind":"flow","flow_id":4}))?;
    sidecar.finish()?;
    let mut raw = Vec::new();
    MultiGzDecoder::new(fs::File::open(temporary.path().join(SIDECAR_FILE_NAME))?)
        .read_to_end(&mut raw)?;
    let first: Value = serde_json::from_slice(
        raw.split(|byte| *byte == b'\n')
            .next()
            .ok_or("missing header")?,
    )?;
    assert_eq!(first.get("record"), Some(&json!("header")));
    assert_eq!(
        first.pointer("/value/version"),
        Some(&json!(
            l2_workbench::evidence::PUBLISHED_EVIDENCE_ENCODING_VERSION
        ))
    );
    let mut decoded = Vec::new();
    l2_workbench::evidence::decode_published_evidence(
        l2_workbench::evidence::PUBLISHED_EVIDENCE_ENCODING_VERSION,
        Cursor::new(raw),
        &mut decoded,
        l2_workbench::evidence::PublishedEvidenceLimits::new(16_000_000, 8_000_000),
    )?;
    let record: Value = serde_json::from_slice(&decoded)?;
    assert_receipt_case(&record)?;
    Ok(())
}

#[test]
fn same_scope_gets_distinct_case_ids_when_graph_content_differs() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let mut sidecar = sidecar_with_budget(temporary.path(), 1_000_000)?;
    let first = case_with_receipt(b"first artifact")?;
    let second = case_with_receipt(b"second artifact")?;
    let scope = json!({"kind": "flow", "flow_id": 5});

    let first_result = sidecar.record_case(&first, &scope)?;
    let second_result = sidecar.record_case(&second, &scope)?;

    assert_ne!(first_result.case_id, second_result.case_id);
    Ok(())
}

#[test]
fn case_id_matches_the_digest_of_its_persisted_record() -> Result<(), Box<dyn Error>> {
    const CASE_ID_PREFIX: &[u8] = b"{\"case_id\":\"";
    const HASH_DOMAIN: &[u8] = b"l2solver-export-case-v2\0";

    let temporary = tempfile::tempdir()?;
    let case = case_with_receipt(b"persisted record identity")?;
    let scope = json!({"kind": "flow", "flow_id": 11});
    let mut sidecar = sidecar_with_budget(temporary.path(), 1_000_000)?;
    let record = sidecar.record_case(&case, &scope)?;
    assert!(record.retained);
    sidecar.finish()?;

    let mut encoded = read_sidecar_bytes(&temporary.path().join(SIDECAR_FILE_NAME))?;
    assert!(encoded.ends_with(b"\n"));
    let placeholder = format!("case-{}", "0".repeat(64));
    assert_eq!(record.case_id.len(), placeholder.len());
    let id_start = CASE_ID_PREFIX.len();
    let id_end = id_start + record.case_id.len();
    assert_eq!(encoded.get(..id_start), Some(CASE_ID_PREFIX));
    assert_eq!(
        encoded.get(id_start..id_end),
        Some(record.case_id.as_bytes())
    );

    encoded
        .get_mut(id_start..id_end)
        .ok_or("case ID field should remain inside the persisted record")?
        .copy_from_slice(placeholder.as_bytes());
    let mut digest = Sha256::new();
    digest.update(HASH_DOMAIN);
    digest.update(1_u64.to_be_bytes());
    digest.update(encoded);
    let recomputed_id = format!("case-{}", l2_core::hex::encode_hex(&digest.finalize()));

    assert_eq!(record.case_id, recomputed_id);
    Ok(())
}

#[test]
fn gzip_sidecar_appends_valid_members_and_checks_each_member_crc() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let mut sidecar = sidecar_with_budget(temporary.path(), 1_000_000)?;
    let empty_member_bytes = sidecar.coverage().retained_bytes;
    assert!(empty_member_bytes > 0);
    let first = case_with_receipt(b"first compressed case")?;
    let second = case_with_receipt(b"second compressed case")?;
    let first_record = sidecar.record_case(&first, &json!({"kind": "flow", "flow_id": 21}))?;
    let second_record = sidecar.record_case(&second, &json!({"kind": "flow", "flow_id": 22}))?;
    assert!(first_record.retained);
    assert!(second_record.retained);
    sidecar.finish()?;

    let sidecar_path = temporary.path().join(SIDECAR_FILE_NAME);
    let mut encoded = fs::read(&sidecar_path)?;
    assert!(encoded.starts_with(&[0x1f, 0x8b]));
    assert_eq!(
        u64::try_from(encoded.len())?,
        empty_member_bytes + first_record.compressed_bytes + second_record.compressed_bytes
    );
    assert_eq!(
        sidecar.coverage().retained_bytes,
        u64::try_from(encoded.len())?
    );
    let records = read_sidecar(&sidecar_path)?;
    assert_eq!(records.len(), 2);
    let first_record_value = records
        .first()
        .ok_or("first gzip member should contain a JSONL record")?;
    let second_record_value = records
        .get(1)
        .ok_or("second gzip member should contain a JSONL record")?;
    assert_eq!(
        first_record_value.get("case_id").and_then(Value::as_str),
        Some(first_record.case_id.as_str())
    );
    assert_eq!(
        second_record_value.get("case_id").and_then(Value::as_str),
        Some(second_record.case_id.as_str())
    );

    let crc_offset = encoded
        .len()
        .checked_sub(8)
        .ok_or("gzip sidecar is missing its trailer")?;
    let crc = encoded
        .get_mut(crc_offset)
        .ok_or("gzip CRC byte is missing")?;
    *crc ^= 1;
    let corrupted_path = temporary.path().join("corrupted-evidence.jsonl.gz");
    fs::write(&corrupted_path, encoded)?;
    let mut crc_checked_reader = MultiGzDecoder::new(fs::File::open(corrupted_path)?);
    let mut decompressed_bytes = Vec::new();
    assert!(
        crc_checked_reader
            .read_to_end(&mut decompressed_bytes)
            .is_err()
    );
    Ok(())
}

#[test]
fn empty_sidecar_is_valid_gzip_when_its_physical_member_fits() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let mut sidecar = sidecar_with_budget(temporary.path(), 1_000_000)?;
    let coverage = sidecar.coverage();
    assert_eq!(coverage.selected_cases, 0);
    assert_eq!(coverage.retained_cases, 0);
    assert_eq!(coverage.raw_retained_bytes, 0);
    assert!(coverage.retained_bytes > 0);
    sidecar.finish()?;

    let path = temporary.path().join(SIDECAR_FILE_NAME);
    let encoded = fs::read(&path)?;
    assert_eq!(u64::try_from(encoded.len())?, coverage.retained_bytes);
    assert_eq!(read_sidecar_bytes(&path)?.len(), 0);

    let zero_budget_directory = tempfile::tempdir()?;
    let mut zero_budget = sidecar_with_budget(zero_budget_directory.path(), 0)?;
    assert_eq!(zero_budget.coverage().retained_bytes, 0);
    zero_budget.finish()?;
    assert_eq!(
        fs::read(zero_budget_directory.path().join(SIDECAR_FILE_NAME))?.len(),
        0
    );
    Ok(())
}
