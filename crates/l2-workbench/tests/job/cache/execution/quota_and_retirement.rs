use super::{ExecFixture, active_staging_directory, assert_active_state, limits, save_cursor};
#[cfg(target_os = "linux")]
use crate::job::cache::thread_read_bytes;
use crate::job::cache::{cache_at, stage_key, write_entry};
use crate::support::TestResult;
use l2_workbench::job::{
    Job,
    cache::{CacheError, CacheReadPolicy, ExecutionCheckpointLimits, StageStatus},
};
use serde_json::json;
use std::fs;

#[test]
fn streaming_checkpoint_grows_its_reservation_with_demand() -> TestResult {
    const TOTAL: u64 = 16 << 20;
    const CHUNK: u64 = 32 << 10;
    let fixture = ExecFixture::new("streaming-credit", TOTAL)?;
    let mut lease = fixture.lease()?;
    let caps = ExecutionCheckpointLimits {
        max_executor_bytes: 32 * CHUNK + 1,
        ..limits()
    };
    lease.save_active(&Job::new("streaming").snapshot()?, caps, |writer| {
        let stream = writer.streams().2;
        stream.write_all(b"x")?;
        let mut reserved = fixture.cache.stats()?.entry_bytes;
        assert!((1..=4096).contains(&reserved));
        // Observe the real reservation rows. Counting their changes is
        // deterministic even on hosts with very different sync latency
        let payload = vec![1; 32 << 10];
        let mut changes = 0;
        for index in 1..=32 {
            stream.write_all(&payload)?;
            let written = index * CHUNK + 1;
            let next = fixture.cache.stats()?.entry_bytes;
            assert!((written..=written + TOTAL / 128).contains(&next));
            changes += u32::from(next != reserved);
            reserved = next;
        }
        assert!(changes <= 12, "observed {changes} reservation updates");
        Ok(json!({}))
    })?;
    // Publishing replaces any unused credit with the actual stored size
    assert!(
        fixture.cache.stats()?.entry_bytes <= caps.max_executor_bytes + caps.max_metadata_bytes
    );
    assert!(lease.load_active(caps)?.is_some());
    Ok(())
}

#[test]
fn pending_writes_share_the_global_quota() -> TestResult {
    let temp = tempfile::tempdir()?;
    let cache = cache_at(temp.path(), 20_000)?;
    let first_key = stage_key("concurrent-reservation-first")?;
    let second_key = stage_key("concurrent-reservation-second")?;
    let (written_tx, written_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let caps = ExecutionCheckpointLimits {
        max_encoded_bytes: 16_000,
        ..limits()
    };
    let first_cache = cache.clone();
    let writer = std::thread::spawn(move || -> Result<(), CacheError> {
        let mut lease = first_cache.lease(&first_key)?;
        let snap = Job::new("first")
            .snapshot()
            .map_err(|_| CacheError::InvalidInput("snapshot"))?;
        lease.save_active(&snap, caps, |streams| {
            streams.streams().0.write_all(&vec![7; 12_000])?;
            written_tx
                .send(())
                .map_err(|_| CacheError::InvalidInput("coord"))?;
            release_rx
                .recv()
                .map_err(|_| CacheError::InvalidInput("coord"))?;
            Ok(json!({}))
        })
    });
    written_rx.recv()?;
    assert!(cache.stats()?.entry_bytes >= 12_000);
    cache.prune()?;
    assert!(cache.stats()?.entry_bytes >= 12_000);
    let mut second = cache.lease(&second_key)?;
    let result = second.save_active(&Job::new("second").snapshot()?, caps, |streams| {
        streams.streams().0.write_all(&vec![9; 12_000])?;
        Ok(json!({}))
    });
    release_tx.send(())?;
    writer.join().map_err(|_| "writer thread panicked")??;
    assert!(matches!(result, Err(CacheError::QuotaExceeded { .. })));
    Ok(())
}

#[test]
fn checkpoint_reservation_eviction_and_peak_replacement_quota() -> TestResult {
    // 1. Small checkpoint does not evict existing results for unused reservation space
    let small = ExecFixture::new("reservation-small", 8_000)?;
    let existing = stage_key("reservation-existing")?;
    write_entry(&small.cache, &existing, &vec![1; 5_000])?;
    let mut lease = small.lease()?;
    lease.save_active(&Job::new("small").snapshot()?, limits(), |w| {
        w.streams().0.write_all(b"x")?;
        Ok(json!({}))
    })?;
    assert!(small.lookup_complete(&existing)?.is_some());

    // 2. Large checkpoint evicts unpinned results when actual bytes need space
    let large = ExecFixture::new("large-reservation-incoming", 12_000)?;
    let l_existing = stage_key("large-reservation-existing")?;
    write_entry(&large.cache, &l_existing, &vec![1; 8_000])?;
    let caps = ExecutionCheckpointLimits {
        max_encoded_bytes: 8_000,
        ..limits()
    };
    let mut l_lease = large.lease()?;
    l_lease.save_active(&Job::new("large").snapshot()?, caps, |w| {
        w.streams().0.write_all(&vec![2; 5_000])?;
        Ok(json!({}))
    })?;
    assert!(large.lookup_complete(&l_existing)?.is_none());
    assert!(l_lease.load_active(caps)?.is_some());

    // 3. Stage replacement must fit while previous stage is still present
    let peak = ExecFixture::new("stage-replacement-peak-quota", 8)?;
    write_entry(&peak.cache, &peak.key, b"first")?;
    let p_lease = peak.lease()?;
    fs::write(p_lease.directory().join("result"), b"latest")?;
    assert!(matches!(
        p_lease.commit(StageStatus::Complete, json!({})),
        Err(CacheError::QuotaExceeded { .. })
    ));
    let prior = peak
        .lookup_complete(&peak.key)?
        .ok_or("prior stage was lost")?;
    assert_eq!(fs::read(prior.directory().join("result.bin"))?, b"first");
    Ok(())
}

#[test]
fn four_simultaneous_writers_cannot_reserve_more_than_the_global_quota() -> TestResult {
    use std::sync::{Arc, Condvar, Mutex, mpsc};
    use std::time::Duration;
    let temp = tempfile::tempdir()?;
    let cache = cache_at(temp.path(), 20_000)?;
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let (events_tx, events_rx) = mpsc::channel();
    let mut threads = Vec::new();
    for number in 0_u8..4 {
        let (cache, key, gate, events) = (
            cache.clone(),
            stage_key(&format!("four-writers-{number}"))?,
            Arc::clone(&gate),
            events_tx.clone(),
        );
        threads.push(std::thread::spawn(move || -> Result<(), CacheError> {
            let mut lease = cache.lease(&key)?;
            let snap = Job::new("concurrent")
                .snapshot()
                .map_err(|_| CacheError::InvalidInput("snap"))?;
            let caps = ExecutionCheckpointLimits {
                max_encoded_bytes: 8_000,
                ..limits()
            };
            lease.save_active(&snap, caps, |writer| {
                let written = writer.streams().0.write_all(&vec![number; 6_000]);
                events
                    .send(written.is_ok())
                    .map_err(|_| CacheError::InvalidInput("coord"))?;
                written?;
                let (lock, wake) = &*gate;
                let mut rel = lock.lock().map_err(|_| CacheError::InvalidInput("coord"))?;
                while !*rel {
                    rel = wake
                        .wait(rel)
                        .map_err(|_| CacheError::InvalidInput("coord"))?;
                }
                drop(rel);
                Ok(json!({}))
            })
        }));
    }
    drop(events_tx);
    let mut accepted = 0;
    let mut event_error = None;
    for _ in 0..4 {
        match events_rx.recv_timeout(Duration::from_secs(20)) {
            Ok(true) => accepted += 1,
            Ok(false) => {}
            Err(err) => {
                event_error = Some(err);
                break;
            }
        }
    }
    let reserved = cache.stats()?.entry_bytes;
    let (lock, wake) = &*gate;
    *lock.lock().map_err(|_| "coordination lock poisoned")? = true;
    wake.notify_all();
    for t in threads {
        match t.join().map_err(|_| "writer thread panicked")? {
            Ok(()) | Err(CacheError::QuotaExceeded { .. }) => {}
            Err(err) => return Err(err.into()),
        }
    }
    if let Some(err) = event_error {
        return Err(err.into());
    }
    assert_eq!((accepted, reserved), (3, 18_000));
    assert!(cache.stats()?.entry_bytes <= 20_000);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn saving_a_large_component_does_not_read_back_its_contents() -> TestResult {
    let fx = ExecFixture::new("streaming-save-io", 32 * 1024 * 1024)?;
    let mut lease = fx.lease()?;
    let data = vec![0x5a; 8 * 1024 * 1024];
    let caps = ExecutionCheckpointLimits {
        max_encoded_bytes: 16 * 1024 * 1024,
        ..limits()
    };
    let before = thread_read_bytes()?;
    lease.save_active(
        &Job::new("large streaming save").snapshot()?,
        caps,
        |writer| {
            writer.streams().0.write_all(&data)?;
            Ok(json!({}))
        },
    )?;
    let read_bytes = thread_read_bytes()?
        .checked_sub(before)
        .ok_or("I/O counter moved backwards")?;
    assert!(
        read_bytes < u64::try_from(data.len() / 2)?,
        "saving read {read_bytes} bytes"
    );
    Ok(())
}

#[test]
fn failed_no_replace_rename_keeps_debris_reserved_until_exclusive_recovery() -> TestResult {
    let fx = ExecFixture::new("rename-collision", 64 * 1024)?;
    let snap = Job::new("rename collision").snapshot()?;
    let mut lease = fx.lease()?;
    save_cursor(&mut lease, &snap, b"committed", json!({"generation": 1}))?;
    let baseline = fx.cache.stats()?.entry_bytes;
    let staging_key = lease
        .directory()
        .parent()
        .ok_or("staging parent is missing")?
        .to_path_buf();
    let entry_root = fx.root().join("cache/entries").join(fx.key.as_str());
    let failed = lease.save_active(&snap, limits(), |writer| {
        writer.streams().2.write_all(b"uncommitted")?;
        let active = active_staging_directory(&staging_key)?;
        let name = active
            .file_name()
            .ok_or(CacheError::InvalidInput("active name is missing"))?;
        fs::create_dir(entry_root.join(name))?;
        Ok(json!({"generation": 2}))
    });
    assert!(failed.is_err());
    let with_debris = fx.cache.stats()?.entry_bytes;
    assert!(with_debris > baseline);
    fx.cache.prune()?;
    assert_eq!(fx.cache.stats()?.entry_bytes, with_debris);
    assert_active_state(&lease, None, Some(&json!({"generation": 1})), None)?;
    drop(lease);
    let lease = fx.lease()?;
    assert_eq!(fx.cache.stats()?.entry_bytes, baseline);
    assert_active_state(&lease, None, Some(&json!({"generation": 1})), None)
}

#[test]
fn retirement_cleanup_failures_keep_retired_bytes_counted_until_prune() -> TestResult {
    const REJECT_CLEANUP: &str = "CREATE TRIGGER reject_cleanup BEFORE DELETE ON retired_generations BEGIN SELECT RAISE(ABORT, 'injected failure'); END;";

    // 1. Terminal commit retirement cleanup failure
    let term = ExecFixture::new("terminal-retirement-usage", 64 * 1024)?;
    let mut t_lease = term.lease()?;
    save_cursor(
        &mut t_lease,
        &Job::new("terminal cleanup").snapshot()?,
        b"pending state",
        json!({}),
    )?;
    let active_bytes = term.cache.stats()?.entry_bytes;
    let t_db = term.db()?;
    t_db.execute_batch(REJECT_CLEANUP)?;
    fs::write(t_lease.directory().join("result"), b"final")?;
    drop(t_lease.commit(StageStatus::Complete, json!({}))?);
    assert!(term.cache.stats()?.entry_bytes >= active_bytes + 5);
    assert!(
        cache_at(term.root(), 64 * 1024)?
            .lookup(&term.key, CacheReadPolicy::CompleteOnly)?
            .is_some()
    );
    t_db.execute_batch("DROP TRIGGER reject_cleanup;")?;
    term.cache.prune()?;
    assert_eq!(term.cache.stats()?.entry_bytes, 5);
    assert!(term.lease()?.load_active(limits())?.is_none());

    // 2. Superseded active generation cleanup failure
    let act = ExecFixture::new("active-retirement-usage", 64 * 1024)?;
    let snap = Job::new("active retirement").snapshot()?;
    let mut a_lease = act.lease()?;
    save_cursor(&mut a_lease, &snap, b"first", json!({"generation": 1}))?;
    let prior_bytes = act.cache.stats()?.entry_bytes;
    let a_db = act.db()?;
    a_db.execute_batch(REJECT_CLEANUP)?;
    save_cursor(&mut a_lease, &snap, b"later", json!({"generation": 2}))?;
    assert_eq!(act.cache.stats()?.entry_bytes, prior_bytes * 2);
    assert_active_state(&a_lease, None, Some(&json!({"generation": 2})), None)?;
    drop(a_lease);
    a_db.execute_batch("DROP TRIGGER reject_cleanup;")?;
    act.cache.prune()?;
    assert_eq!(act.cache.stats()?.entry_bytes, prior_bytes);

    // 3. Superseded stage cleanup failure
    let stg = ExecFixture::new("stage-retirement-usage", 64 * 1024)?;
    write_entry(&stg.cache, &stg.key, b"first")?;
    let s_db = stg.db()?;
    s_db.execute_batch(REJECT_CLEANUP)?;
    write_entry(&stg.cache, &stg.key, b"latest")?;
    assert_eq!(stg.cache.stats()?.entry_bytes, 11);
    s_db.execute_batch("DROP TRIGGER reject_cleanup;")?;
    stg.cache.prune()?;
    assert_eq!(stg.cache.stats()?.entry_bytes, 6);
    Ok(())
}

#[test]
fn terminal_commit_nested_sync_hardlink_rejection_and_ambiguous_publication() -> TestResult {
    // 1. Nested stage directories sync cleanly
    let nested_fx = ExecFixture::new("nested-terminal", 64 * 1024)?;
    let n_lease = nested_fx.lease()?;
    let nested = n_lease.directory().join("nested/child");
    fs::create_dir_all(&nested)?;
    fs::write(nested.join("result"), b"nested result")?;
    let entry = n_lease.commit(StageStatus::Complete, json!({}))?;
    assert_eq!(
        fs::read(entry.directory().join("nested/child/result"))?,
        b"nested result"
    );

    // 2. Hardlinked stage files rejected while preserving prior results & active gen
    #[cfg(unix)]
    {
        let hl = ExecFixture::new("terminal-hardlink", 64 * 1024)?;
        write_entry(&hl.cache, &hl.key, b"previous")?;
        let mut lease = hl.lease()?;
        save_cursor(
            &mut lease,
            &Job::new("hardlinked output").snapshot()?,
            b"cursor",
            json!({}),
        )?;
        let outside = hl.root().join("outside");
        fs::write(&outside, b"new")?;
        fs::hard_link(&outside, lease.directory().join("result"))?;
        assert!(lease.commit(StageStatus::Complete, json!({})).is_err());
        assert_eq!(fs::read(outside)?, b"new");
        let prior = hl.lookup_complete(&hl.key)?.ok_or("prior stage was lost")?;
        assert_eq!(fs::read(prior.directory().join("result.bin"))?, b"previous");
        drop(prior);
        assert!(hl.lease()?.load_active(limits())?.is_some());
    }

    // 3. Ambiguous publication keeps renamed output counted until recovery
    let amb = ExecFixture::new("terminal-ambiguous-publication", 64 * 1024)?;
    write_entry(&amb.cache, &amb.key, b"previous")?;
    let mut lease = amb.lease()?;
    save_cursor(
        &mut lease,
        &Job::new("ambiguous publication").snapshot()?,
        b"cursor",
        json!({}),
    )?;
    let baseline = amb.cache.stats()?.entry_bytes;
    let generation = lease
        .directory()
        .file_name()
        .ok_or("stage generation is missing")?
        .to_owned();
    let dest = amb
        .root()
        .join("cache/entries")
        .join(amb.key.as_str())
        .join(generation);
    fs::write(lease.directory().join("result"), b"new")?;
    let db = amb.db()?;
    db.execute_batch("CREATE TRIGGER reject_result BEFORE INSERT ON entries BEGIN SELECT RAISE(ABORT, 'injected failure'); END;")?;
    assert!(lease.commit(StageStatus::Complete, json!({})).is_err());
    assert!(dest.exists());
    assert_eq!(amb.cache.stats()?.entry_bytes, baseline + 3);
    db.execute_batch("DROP TRIGGER reject_result;")?;
    let lease = amb.lease()?;
    assert!(!dest.exists());
    assert_eq!(amb.cache.stats()?.entry_bytes, baseline);
    assert!(lease.load_active(limits())?.is_some());
    drop(lease);
    let prior = amb
        .lookup_complete(&amb.key)?
        .ok_or("prior stage was lost")?;
    assert_eq!(fs::read(prior.directory().join("result.bin"))?, b"previous");
    Ok(())
}

#[test]
fn workspace_reservations_cover_repeated_writes_and_release_unused_credit() -> TestResult {
    use l2_workbench::job::{MemoryBudget, cache::Cache};
    let temp = tempfile::tempdir()?;
    let cache = Cache::open_job(temp.path(), MemoryBudget::new(64 << 20))?;
    let mut lease = cache.lease(&stage_key("bounded-workspace-credit")?)?;
    let caps = ExecutionCheckpointLimits {
        max_encoded_bytes: 256 * 1024,
        ..limits()
    };
    let chunk = [1; 8192];
    let before = cache.stats()?.entry_bytes;
    let mut reserved = 0;
    lease.save_active(&Job::new("graph").snapshot()?, caps, |writer| {
        let (graph, _, _) = writer.streams();
        graph.write_all(&chunk)?;
        reserved = cache.stats()?.entry_bytes;
        for _ in 1..32 {
            graph.write_all(&chunk)?;
        }
        // Reserving capacity is a durable transaction, so avoid one per I/O buffer
        assert_eq!(cache.stats()?.entry_bytes, reserved);
        Ok(json!({}))
    })?;
    let used = cache.stats()?.entry_bytes - before;
    assert!(used >= caps.max_encoded_bytes && used < reserved);
    let mut active = lease.load_active(caps)?.ok_or("lost checkpoint")?;
    assert_eq!(
        std::io::copy(active.streams().0, &mut std::io::sink())?,
        caps.max_encoded_bytes
    );
    Ok(())
}
