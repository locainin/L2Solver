use super::*;

#[test]
fn cancelled_capture_ingestion_drops_uncommitted_cache_work() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let capture_path = directory.path().join("capture.pcap");
    fs::write(&capture_path, LLDP_CAPTURE)?;
    let cache = open_test_cache(directory.path())?;
    let job = Job::new("cancelled capture acquisition");
    job.request_cancel();
    let options = AcquisitionOptions {
        cache: Some(&cache),
        job: Some(&job),
        ..AcquisitionOptions::default()
    };

    assert!(acquire_indexed_source(&capture_path, directory.path(), &options).is_err());
    assert_eq!(cache.stats()?.entries, 0);
    assert_eq!(
        job.snapshot()?
            .phase(Phase::Ingestion)
            .map(|phase| phase.state),
        Some(PhaseState::Cancelled)
    );
    Ok(())
}

#[test]
fn concurrent_capture_acquisition_waits_for_alias_writer_and_reuses_its_index()
-> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let capture_path = directory.path().join("capture.pcap");
    fs::write(&capture_path, LLDP_CAPTURE)?;
    let cache = open_test_cache(directory.path())?;
    let initial = acquire_indexed_source(
        &capture_path,
        directory.path(),
        &AcquisitionOptions {
            cache: Some(&cache),
            ..AcquisitionOptions::default()
        },
    )?;
    let source_id = initial.receipt.source_id.clone();
    drop(initial);

    // Hold the source alias as though a competing process is updating the index
    let fingerprint = SourceFingerprint::fast(&capture_path)?;
    let alias_key = source_alias_key(&fingerprint)?;
    let writer_lease = cache.lease(&alias_key)?;
    let job = Job::new("concurrent capture acquisition");
    let (sender, receiver) = mpsc::channel();
    let worker_parent = directory.path().to_path_buf();
    let worker_job = job.clone();
    let worker = thread::spawn(move || {
        let options = AcquisitionOptions {
            cache: Some(&cache),
            job: Some(&worker_job),
            ..AcquisitionOptions::default()
        };
        let result = acquire_indexed_source(&capture_path, &worker_parent, &options)
            .map(|indexed| indexed.receipt.source_id)
            .map_err(|error| error.to_string());
        let _ = sender.send(result);
    });

    assert!(receiver.recv_timeout(Duration::from_millis(100)).is_err());
    drop(writer_lease);
    assert_eq!(
        receiver.recv_timeout(Duration::from_secs(3))?,
        Ok(source_id)
    );
    worker
        .join()
        .map_err(|_| "capture acquisition worker panicked")?;

    let snapshot = job.snapshot()?;
    assert_eq!(
        snapshot.phase(Phase::Ingestion).map(|phase| phase.state),
        Some(PhaseState::Skipped)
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
fn persistently_busy_alias_falls_back_to_temporary_index_with_progress_message()
-> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let capture_path = directory.path().join("capture.pcap");
    fs::write(&capture_path, LLDP_CAPTURE)?;
    let cache = open_test_cache(directory.path())?;
    let fingerprint = SourceFingerprint::fast(&capture_path)?;
    let alias_key = source_alias_key(&fingerprint)?;
    let writer_lease = cache.lease(&alias_key)?;
    let job = Job::new("busy capture cache");
    let options = AcquisitionOptions {
        cache: Some(&cache),
        job: Some(&job),
        ..AcquisitionOptions::default()
    };

    let indexed = acquire_indexed_source(&capture_path, directory.path(), &options)?;
    assert!(indexed.receipt.source_id.starts_with("sha256:"));
    let snapshot = job.snapshot()?;
    let phase = snapshot
        .phase(Phase::Ingestion)
        .ok_or("capture acquisition records ingestion progress")?;
    assert_eq!(phase.state, PhaseState::Completed);
    assert!(phase.message.as_deref().is_some_and(|message| {
        let message = message.to_ascii_lowercase();
        message.contains("temporary") && message.contains("cache")
    }));
    assert!(
        job.snapshot()?
            .counters
            .get(&Counter::CacheMisses)
            .copied()
            .unwrap_or(0)
            > 0
    );
    drop(indexed);
    drop(writer_lease);
    Ok(())
}

#[test]
fn busy_content_index_lease_does_not_restart_completed_ingestion() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let capture_path = directory.path().join("capture.pcap");
    fs::write(&capture_path, LLDP_CAPTURE)?;
    let cache = open_test_cache(directory.path())?;
    let identity = SourceIdentity::sha256_file(&capture_path)?;
    let source_key = source_index_key(&identity)?;
    cache.clear()?;
    let writer_lease = cache.lease(&source_key)?;
    let job = Job::new("contended content index");
    let (sender, receiver) = mpsc::channel();
    let worker_parent = directory.path().to_path_buf();
    let worker_job = job.clone();
    let worker = thread::spawn(move || {
        let options = AcquisitionOptions {
            cache: Some(&cache),
            job: Some(&worker_job),
            ..AcquisitionOptions::default()
        };
        let result = acquire_indexed_source(&capture_path, &worker_parent, &options)
            .map(|indexed| indexed.receipt.source_id)
            .map_err(|error| error.to_string());
        let _ = sender.send(result);
    });

    let expected_bytes = u64::try_from(LLDP_CAPTURE.len())?;
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let completed = job
            .snapshot()?
            .phase(Phase::Ingestion)
            .map(|phase| phase.completed)
            .unwrap_or_default();
        if completed == expected_bytes {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "capture ingestion must reach EOF"
        );
        thread::sleep(Duration::from_millis(10));
    }

    drop(writer_lease);
    let SourceIdentity::Sha256(digest) = identity else {
        return Err("source hashing must return a strong identity".into());
    };
    assert_eq!(
        receiver.recv_timeout(Duration::from_secs(3))?,
        Ok(format!("sha256:{digest}"))
    );
    worker
        .join()
        .map_err(|_| "capture acquisition worker panicked")?;
    assert_eq!(
        job.snapshot()?
            .phase(Phase::Ingestion)
            .map(|phase| phase.completed),
        Some(expected_bytes)
    );
    Ok(())
}

#[test]
fn indexed_flow_analysis_cache_requires_matching_reconstruction_limits()
-> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let capture_path = directory.path().join("flow.pcap");
    fs::write(&capture_path, single_flow_capture())?;
    let cache = open_test_cache(directory.path())?;
    let acquisition = AcquisitionOptions {
        cache: Some(&cache),
        ..AcquisitionOptions::default()
    };
    let indexed = acquire_indexed_source(&capture_path, directory.path(), &acquisition)?;
    let options = IndexedAnalysisOptions {
        include_cohorts: false,
        ..IndexedAnalysisOptions::default()
    };
    let first = analyze_indexed_source_with_context(
        &indexed.store,
        &indexed.receipt,
        options,
        IndexedAnalysisContext {
            cache: Some(&cache),
            job: None,
            strict_cache: false,
        },
        |_| Ok(()),
    )?;
    assert_eq!(first.analysis.flows, 1);
    drop(indexed);

    let indexed = acquire_indexed_source(&capture_path, directory.path(), &acquisition)?;
    let job = Job::new("cached native flow analysis");
    let cached = analyze_indexed_source_with_context(
        &indexed.store,
        &indexed.receipt,
        options,
        IndexedAnalysisContext {
            cache: Some(&cache),
            job: Some(&job),
            strict_cache: false,
        },
        |_| Ok(()),
    )?;
    assert_eq!(cached.analysis.flows, 1);
    assert!(
        job.snapshot()?
            .counters
            .get(&Counter::CacheHits)
            .copied()
            .unwrap_or(0)
            > 0
    );

    let changed_limits = Limits {
        frames: 1,
        ..Limits::default()
    };
    let changed_job = Job::new("native flow analysis with changed limits");
    let changed = analyze_indexed_source_with_context(
        &indexed.store,
        &indexed.receipt,
        IndexedAnalysisOptions {
            limits: changed_limits,
            include_cohorts: false,
        },
        IndexedAnalysisContext {
            cache: Some(&cache),
            job: Some(&changed_job),
            strict_cache: false,
        },
        |_| Ok(()),
    )?;
    assert_eq!(changed.analysis.flows, 1);
    assert!(
        changed_job
            .snapshot()?
            .counters
            .get(&Counter::CacheMisses)
            .copied()
            .unwrap_or(0)
            > 0,
        "changing reconstruction limits must not reuse a native flow Case"
    );
    Ok(())
}

#[test]
fn prior_cooked_index_and_alias_are_not_reused() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let capture_path = directory.path().join("cooked.pcap");
    let bytes = cooked_flow_capture()?;
    fs::write(&capture_path, &bytes)?;
    let cache = open_test_cache(directory.path())?;
    let identity = SourceIdentity::sha256_file(&capture_path)?;
    let old_index_key = StageKey::new(
        "capture_index",
        5,
        "pcap-index-v1",
        &json!({}),
        &identity,
        &[],
    )?;
    let lease = cache.lease(&old_index_key)?;
    let index_dir = lease.directory().join("index");
    fs::create_dir(&index_dir)?;
    let mut store = Store::create(&index_dir, Options::default())?;
    let mut old_receipt = store.ingest("legacy", Cursor::new(&bytes))?;
    drop(store);
    // Recreate the older index that stored cooked packets without flow facts
    let connection = rusqlite::Connection::open(index_dir.join("index.sqlite"))?;
    connection.execute_batch("UPDATE packets SET flow=NULL,payload_length=0,direction=0; DELETE FROM flows; UPDATE sources SET unsupported=packets; PRAGMA user_version=5;")?;
    drop(connection);
    old_receipt.transport_packets = 0;
    old_receipt.unsupported_transport_packets = old_receipt.packets;
    drop(lease.commit(StageStatus::Complete, json!({"receipt": old_receipt}))?);
    let fingerprint = SourceFingerprint::fast(&capture_path)?;
    let alias = StageKey::new(
        "capture_source",
        5,
        "pcap-source-alias-v1",
        &json!({}),
        &SourceIdentity::Fast(fingerprint.sample_hint()),
        &[],
    )?;
    let lease = cache.lease(&alias)?;
    drop(lease.commit(
        StageStatus::Complete,
        json!({"fingerprint": fingerprint, "receipt": old_receipt}),
    )?);

    let job = Job::new("rebuild prior cooked index");
    let rebuilt = acquire_indexed_source(
        &capture_path,
        directory.path(),
        &AcquisitionOptions {
            cache: Some(&cache),
            job: Some(&job),
            strict_cache: true,
            ..AcquisitionOptions::default()
        },
    )?;
    assert_eq!(
        (
            rebuilt.receipt.transport_packets,
            rebuilt.receipt.unsupported_transport_packets
        ),
        (1, 0)
    );
    assert!(
        rebuilt
            .store
            .packet(&rebuilt.receipt.source_id, 1)?
            .flow
            .is_some()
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
