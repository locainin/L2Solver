use super::*;

#[test]
fn published_capture_index_can_be_reused_without_reingestion() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let capture = LLDP_CAPTURE;
    let mut store = Store::create(directory.path(), Options::default())?;
    let receipt = store.ingest("input", Cursor::new(capture))?;
    drop(store);

    let store = Store::open(directory.path(), Options::default())?;
    let coverage = analyze_indexed_source(
        &store,
        &receipt,
        IndexedAnalysisOptions {
            limits: Limits::default(),
            include_cohorts: true,
        },
        |_| Ok(()),
    )?;
    assert_eq!(coverage.source.source_id, receipt.source_id);
    assert_eq!(coverage.source.bytes, u64::try_from(capture.len())?);
    assert_eq!(coverage.source.packet_records, 1);
    assert_eq!(coverage.source.packets_without_supported_transport, 1);
    assert_eq!(coverage.analysis.flows, 0);
    assert_eq!(source_coverage(&receipt).bytes, coverage.source.bytes);
    Ok(())
}

#[test]
fn cached_receipt_cannot_be_applied_to_another_index() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let capture = LLDP_CAPTURE;
    let mut store = Store::create(directory.path(), Options::default())?;
    let mut receipt = store.ingest("input", Cursor::new(capture))?;
    receipt.source_id = format!("sha256:{}", "00".repeat(32));

    let result =
        analyze_indexed_source(&store, &receipt, IndexedAnalysisOptions::default(), |_| {
            Ok(())
        });
    assert!(result.is_err());
    Ok(())
}

#[test]
fn cached_receipt_must_match_indexed_source_metadata() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let capture = LLDP_CAPTURE;
    let mut store = Store::create(directory.path(), Options::default())?;
    let receipt = store.ingest("input", Cursor::new(capture))?;

    for (bytes, packets) in [(0, receipt.packets), (receipt.bytes, 0)] {
        let mut mismatched = receipt.clone();
        mismatched.bytes = bytes;
        mismatched.packets = packets;
        assert!(
            analyze_indexed_source(
                &store,
                &mismatched,
                IndexedAnalysisOptions::default(),
                |_| Ok(())
            )
            .is_err(),
            "receipt byte and packet totals must match the indexed source"
        );
    }
    Ok(())
}

#[test]
fn cached_receipt_rejects_stale_transport_totals_and_collection_summary()
-> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let mut store = Store::create(directory.path(), Options::default())?;
    let receipt = store.ingest("input", Cursor::new(LLDP_CAPTURE))?;
    let mut changed_counts = receipt.clone();
    changed_counts.transport_packets = 1;
    changed_counts.unsupported_transport_packets = 0;
    let mut changed_collection = receipt;
    changed_collection.collection_summary.capture_dropped += 1;
    for stale in [changed_counts, changed_collection] {
        assert!(
            analyze_indexed_source(
                &store,
                &stale,
                IndexedAnalysisOptions::default(),
                |_| Ok(())
            )
            .is_err()
        );
    }
    Ok(())
}

#[test]
fn ingest_receipt_roundtrips_with_canonical_collection_summary() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let capture = LLDP_CAPTURE;
    let mut store = Store::create(directory.path(), Options::default())?;
    let receipt = store.ingest("input", Cursor::new(capture))?;
    let encoded = serde_json::to_vec(&receipt)?;
    let decoded: IngestReceipt = serde_json::from_slice(&encoded)?;

    assert_eq!(
        serde_json::to_value(decoded)?,
        serde_json::to_value(receipt)?
    );
    Ok(())
}

#[test]
fn warm_cached_capture_index_skips_ingestion() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let capture_path = directory.path().join("capture.pcap");
    fs::write(&capture_path, LLDP_CAPTURE)?;
    let cache = open_test_cache(directory.path())?;
    let options = AcquisitionOptions {
        cache: Some(&cache),
        ..AcquisitionOptions::default()
    };

    let first = acquire_indexed_source(&capture_path, directory.path(), &options)?;
    let source_id = first.receipt.source_id.clone();
    drop(first);

    let job = Job::new("cached capture acquisition");
    let options = AcquisitionOptions {
        cache: Some(&cache),
        job: Some(&job),
        ..AcquisitionOptions::default()
    };
    let reused = acquire_indexed_source(&capture_path, directory.path(), &options)?;
    assert_eq!(reused.receipt.source_id, source_id);

    let snapshot = job.snapshot()?;
    assert_eq!(
        snapshot.phase(Phase::Ingestion).map(|phase| phase.state),
        Some(PhaseState::Skipped)
    );
    assert_eq!(
        snapshot
            .phase(Phase::Ingestion)
            .map(|phase| phase.completed),
        Some(0)
    );
    assert_eq!(
        snapshot
            .counters
            .get(&Counter::Packets)
            .copied()
            .unwrap_or(0),
        0
    );
    assert!(
        snapshot
            .counters
            .get(&Counter::CacheHits)
            .copied()
            .unwrap_or(0)
            > 0
    );
    Ok(())
}

#[test]
fn fresh_lldp_tcp_capture_counts_packets_and_warm_cache_reuse_counts_none()
-> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let capture_path = directory.path().join("mixed.pcap");
    fs::write(&capture_path, capture_with_lldp_and_tcp()?)?;
    let cache = open_test_cache(directory.path())?;
    let job = Job::new("mixed capture acquisition");
    let options = AcquisitionOptions {
        cache: Some(&cache),
        job: Some(&job),
        ..AcquisitionOptions::default()
    };

    let indexed = acquire_indexed_source(&capture_path, directory.path(), &options)?;
    assert_eq!(indexed.receipt.packets, 2);
    assert_eq!(indexed.receipt.transport_packets, 1);
    assert_eq!(indexed.receipt.unsupported_transport_packets, 1);
    assert_eq!(
        job.snapshot()?
            .counters
            .get(&Counter::Packets)
            .copied()
            .unwrap_or(0),
        2
    );
    drop(indexed);

    let warm_job = Job::new("warm mixed capture acquisition");
    let options = AcquisitionOptions {
        cache: Some(&cache),
        job: Some(&warm_job),
        ..AcquisitionOptions::default()
    };
    let reused = acquire_indexed_source(&capture_path, directory.path(), &options)?;
    assert_eq!(reused.receipt.packets, 2);
    assert_eq!(
        warm_job
            .snapshot()?
            .counters
            .get(&Counter::Packets)
            .copied()
            .unwrap_or(0),
        0
    );
    Ok(())
}

#[test]
fn renamed_capture_reuses_content_addressed_index() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let original = directory.path().join("original.pcap");
    let renamed = directory.path().join("renamed.pcap");
    fs::write(&original, LLDP_CAPTURE)?;
    fs::copy(&original, &renamed)?;
    let cache = open_test_cache(directory.path())?;
    let options = AcquisitionOptions {
        cache: Some(&cache),
        ..AcquisitionOptions::default()
    };

    let first = acquire_indexed_source(&original, directory.path(), &options)?;
    let source_id = first.receipt.source_id.clone();
    drop(first);

    let job = Job::new("renamed capture acquisition");
    let options = AcquisitionOptions {
        cache: Some(&cache),
        job: Some(&job),
        ..AcquisitionOptions::default()
    };
    let reused = acquire_indexed_source(&renamed, directory.path(), &options)?;
    assert_eq!(reused.receipt.source_id, source_id);
    assert_eq!(
        job.snapshot()?
            .phase(Phase::Ingestion)
            .map(|phase| phase.state),
        Some(PhaseState::Skipped)
    );
    Ok(())
}

#[test]
fn changed_capture_content_misses_cached_index() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let capture_path = directory.path().join("capture.pcap");
    fs::write(&capture_path, LLDP_CAPTURE)?;
    let cache = open_test_cache(directory.path())?;
    let options = AcquisitionOptions {
        cache: Some(&cache),
        ..AcquisitionOptions::default()
    };
    let first = acquire_indexed_source(&capture_path, directory.path(), &options)?;
    let source_id = first.receipt.source_id.clone();
    drop(first);

    fs::write(&capture_path, STP_CAPTURE)?;
    let job = Job::new("changed capture acquisition");
    let options = AcquisitionOptions {
        cache: Some(&cache),
        job: Some(&job),
        ..AcquisitionOptions::default()
    };
    let changed = acquire_indexed_source(&capture_path, directory.path(), &options)?;
    assert_ne!(changed.receipt.source_id, source_id);
    assert_eq!(
        job.snapshot()?
            .phase(Phase::Ingestion)
            .map(|phase| phase.state),
        Some(PhaseState::Completed)
    );
    assert!(
        job.snapshot()?
            .counters
            .get(&Counter::CacheMisses)
            .copied()
            .unwrap_or(0)
            > 0
    );
    Ok(())
}

#[test]
fn strict_cache_rejects_a_stale_caller_fingerprint() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let capture_path = directory.path().join("capture.pcap");
    fs::write(&capture_path, LLDP_CAPTURE)?;
    let fingerprint = SourceFingerprint::fast(&capture_path)?;
    fs::write(&capture_path, STP_CAPTURE)?;
    let cache = open_test_cache(directory.path())?;
    let options = AcquisitionOptions {
        cache: Some(&cache),
        fingerprint: Some(fingerprint),
        strict_cache: true,
        ..AcquisitionOptions::default()
    };

    assert!(acquire_indexed_source(&capture_path, directory.path(), &options).is_err());
    assert_eq!(cache.stats()?.entries, 0);
    Ok(())
}

#[test]
fn strict_cache_checks_content_before_trusting_a_matching_fast_alias() -> Result<(), Box<dyn Error>>
{
    let directory = tempfile::tempdir()?;
    let capture_path = directory.path().join("capture.pcap");
    fs::write(&capture_path, LLDP_CAPTURE)?;
    let cache = open_test_cache(directory.path())?;
    let acquisition = AcquisitionOptions {
        cache: Some(&cache),
        ..AcquisitionOptions::default()
    };
    let indexed = acquire_indexed_source(&capture_path, directory.path(), &acquisition)?;
    let expected_source_id = indexed.receipt.source_id.clone();
    let mut incorrect_receipt = indexed.receipt.clone();
    incorrect_receipt.source_id = format!("sha256:{}", "00".repeat(32));
    drop(indexed);

    let fingerprint = SourceFingerprint::fast(&capture_path)?;
    let alias_key = StageKey::new(
        "capture_source",
        SCHEMA_VERSION,
        "pcap-source-alias-v2",
        &json!({}),
        &SourceIdentity::Fast(fingerprint.sample_hint()),
        &[],
    )?;
    let lease = cache.lease(&alias_key)?;
    drop(lease.commit(
        StageStatus::Complete,
        json!({
            "fingerprint": fingerprint,
            "receipt": incorrect_receipt,
        }),
    )?);

    let strict = AcquisitionOptions {
        cache: Some(&cache),
        strict_cache: true,
        ..AcquisitionOptions::default()
    };
    let checked = acquire_indexed_source(&capture_path, directory.path(), &strict)?;
    assert_eq!(checked.receipt.source_id, expected_source_id);
    assert!(
        cache
            .lookup(&alias_key, CacheReadPolicy::CompleteOnly)?
            .is_some()
    );
    Ok(())
}
