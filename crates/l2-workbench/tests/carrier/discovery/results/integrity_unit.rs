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
        let mut stmt =
            db.prepare("SELECT sample_id, payload_sha256 FROM sample_receipts ORDER BY sample_id")?;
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
    assert_eq!(
        l2_core::hex::encode_hex(&legacy.finalize()),
        summary.result_sha256
    );
    Ok(())
}
