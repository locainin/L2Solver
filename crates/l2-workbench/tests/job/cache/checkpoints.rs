use std::{error::Error, fs, path::Path};

use l2_workbench::job::{
    CacheFallbackKind, CacheStage, Counter, Job, RecoveryCandidateSample, RecoveryTransition,
    RecoveryTransitionOutcome, RecoveryTransitionSample, RecoveryTransitionStage,
    cache::{Cache, CacheError, CheckpointStatus},
};
use serde_json::{Value, json};

use super::{cache_at, execution, missing, stage_key, write_entry};

#[test]
fn active_checkpoints_pin_entries_and_preserve_the_job_snapshot() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let cache = cache_at(temporary.path(), 1024)?;
    let key = stage_key("resumable-stage")?;
    let directory = write_entry(&cache, &key, b"stage-output")?;
    let snapshot = Job::new("durable recovery").snapshot()?;

    cache.write_checkpoint(&key, &snapshot, CheckpointStatus::Active)?;
    let tight_cache = cache_at(temporary.path(), 0)?;
    let checkpoint = cache
        .read_checkpoint(&key)?
        .ok_or_else(|| missing("durable checkpoint should be available"))?;
    assert_eq!(checkpoint.key, key);
    assert_eq!(checkpoint.status, CheckpointStatus::Active);
    assert_eq!(
        checkpoint.snapshot_version,
        l2_workbench::job::cache::JOB_SNAPSHOT_VERSION
    );
    assert_eq!(checkpoint.snapshot, snapshot);
    let report = tight_cache.clear()?;
    assert_eq!(report.removed_entries, 0);
    assert!(directory.is_dir());
    assert_eq!(
        tight_cache.stats()?.over_limit_bytes,
        b"stage-output".len() as u64
    );

    tight_cache.write_checkpoint(&key, &snapshot, CheckpointStatus::Complete)?;
    assert_eq!(tight_cache.clear()?.removed_entries, 1);
    assert!(!directory.exists());
    Ok(())
}

#[test]
fn stale_staging_active_execution() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let cache = cache_at(temporary.path(), 64 * 1024)?;
    let key = stage_key("stale-work")?;
    let snapshot = Job::new("recover interrupted stage").snapshot()?;
    let mut lease = cache.lease(&key)?;
    lease.save_active(&snapshot, execution::limits(), |writer| {
        writer.streams().2.write_all(b"resume-at-12")?;
        Ok(json!({"next": 12}))
    })?;
    let staging_key = lease
        .directory()
        .parent()
        .ok_or_else(|| missing("staging key directory missing"))?
        .to_path_buf();
    drop(lease);
    let abandoned = staging_key.join("lease-abandoned");
    fs::create_dir(&abandoned)?;
    fs::write(abandoned.join("uncommitted"), b"discard")?;

    // A crash can leave a private stage even though the execution is already committed
    let reopened = cache_at(temporary.path(), 64 * 1024)?;
    assert!(!abandoned.exists());
    let resumed = reopened.lease(&key)?;
    let mut active = resumed
        .load_active(execution::limits())?
        .ok_or_else(|| missing("active execution disappeared"))?;
    let mut cursor = Vec::new();
    active.streams().2.read_to_end(&mut cursor)?;
    assert_eq!(cursor, b"resume-at-12");
    assert_eq!(active.snapshot(), &snapshot);
    Ok(())
}

#[test]
fn checkpoint_snapshot_versions_are_validated_before_restore() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let cache = cache_at(temporary.path(), 1024)?;
    let key = stage_key("versioned-checkpoint")?;
    let snapshot = Job::new("versioned checkpoint").snapshot()?;
    cache.write_checkpoint(&key, &snapshot, CheckpointStatus::Active)?;

    let database =
        rusqlite::Connection::open(temporary.path().join("state").join("cache.sqlite3"))?;
    database.execute(
        "UPDATE checkpoints SET snapshot_version = 999 WHERE key = ?1",
        [key.as_str()],
    )?;
    drop(database);

    assert!(matches!(
        cache.read_checkpoint(&key),
        Err(CacheError::CorruptCheckpoint)
    ));
    Ok(())
}

#[test]
fn checkpoint_version_five_round_trips_transitions_and_reads_legacy_versions()
-> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let cache = cache_at(temporary.path(), 1024)?;
    let current_key = stage_key("version-five-transitions")?;
    let current_job = Job::new("version five checkpoint");
    current_job.record_cache_fallback(
        CacheStage::CaseRecovery,
        CacheFallbackKind::CommitCaseTooLarge,
        format_args!("Case JSON exceeds the recovery-cache limit"),
    )?;
    current_job.increment(Counter::RecordInputApplications, 3)?;
    current_job.record_recovery_transition(RecoveryTransition {
        stage: RecoveryTransitionStage::Schema,
        outcome: RecoveryTransitionOutcome::ReportRetained,
        sample: None,
    })?;
    let current_snapshot = current_job.snapshot()?;
    cache.write_checkpoint(&current_key, &current_snapshot, CheckpointStatus::Active)?;
    let current = cache
        .read_checkpoint(&current_key)?
        .ok_or_else(|| missing("version-five checkpoint should be available"))?;
    assert_eq!(current.snapshot_version, 5);
    assert_eq!(current.snapshot, current_snapshot);
    for version in [1, 2, 3] {
        assert_legacy_checkpoint(&cache, temporary.path(), version)?;
    }
    Ok(())
}

fn assert_legacy_checkpoint(
    cache: &Cache,
    directory: &Path,
    version: u32,
) -> Result<(), Box<dyn Error>> {
    let key = stage_key(&format!("compatible-version-{version}"))?;
    let legacy_job = Job::new("compatible legacy checkpoint");
    legacy_job.record_cache_fallback(
        CacheStage::CaseRecovery,
        CacheFallbackKind::InvalidEntry,
        format_args!("cached Case could not be restored"),
    )?;
    legacy_job.record_recovery_transition(RecoveryTransition {
        stage: RecoveryTransitionStage::Schema,
        outcome: RecoveryTransitionOutcome::Hypothesis,
        sample: Some(RecoveryTransitionSample::Candidate(
            RecoveryCandidateSample {
                candidate_index: 1,
                input_node_id: 2,
                input_blob_sha256: [3; 32],
                input_batch_sha256: [4; 32],
                task_sha256: [5; 32],
                source_range: None,
                input_count: 1,
                evidence_node_id: Some(6),
            },
        )),
    })?;
    let mut legacy_json = serde_json::to_value(legacy_job.snapshot()?)?;
    if version < 3 {
        legacy_json
            .as_object_mut()
            .ok_or_else(|| missing("snapshot must be an object"))?
            .remove("recovery_transitions");
        legacy_json
            .get_mut("counters")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| missing("snapshot counters must be an object"))?
            .remove("record_input_applications");
    } else {
        let sample = legacy_json
            .pointer_mut("/recovery_transitions/records/0/sample")
            .ok_or_else(|| missing("legacy candidate sample is missing"))?;
        *sample = sample
            .get("detail")
            .cloned()
            .ok_or_else(|| missing("candidate detail is missing"))?;
    }
    let expected: l2_workbench::job::JobSnapshot = serde_json::from_value(legacy_json.clone())?;
    cache.write_checkpoint(&key, &legacy_job.snapshot()?, CheckpointStatus::Active)?;
    let database = rusqlite::Connection::open(directory.join("state").join("cache.sqlite3"))?;
    database.execute(
        "UPDATE checkpoints SET snapshot_version = ?1, snapshot_json = ?2 WHERE key = ?3",
        rusqlite::params![version, serde_json::to_string(&legacy_json)?, key.as_str()],
    )?;
    drop(database);
    let legacy = cache
        .read_checkpoint(&key)?
        .ok_or_else(|| missing("legacy checkpoint should be available"))?;
    assert_eq!(legacy.snapshot_version, version);
    assert_eq!(legacy.snapshot, expected);
    let restored = Job::new("restored legacy checkpoint");
    restored.restore(legacy.snapshot)?;
    assert_eq!(
        restored
            .snapshot()?
            .counters
            .get(&Counter::RecordInputApplications),
        Some(&0)
    );
    Ok(())
}

#[test]
fn checkpoint_read_rejects_invalid_job_phase_structure() -> Result<(), Box<dyn Error>> {
    for corruption in ["missing", "duplicate", "invalid progress"] {
        let temporary = tempfile::tempdir()?;
        let cache = cache_at(temporary.path(), 1024)?;
        let key = stage_key("malformed-phase-checkpoint")?;
        let snapshot = Job::new("checkpoint with invalid phases").snapshot()?;
        cache.write_checkpoint(&key, &snapshot, CheckpointStatus::Active)?;
        let mut value = serde_json::to_value(snapshot)?;
        let phases = value
            .get_mut("phases")
            .and_then(serde_json::Value::as_array_mut)
            .ok_or("checkpoint phase list is missing")?;
        match corruption {
            "missing" => phases.clear(),
            "duplicate" => {
                let first = phases.first().cloned().ok_or("first phase is missing")?;
                *phases.get_mut(1).ok_or("second phase is missing")? = first;
            }
            _ => {
                let first = phases.first_mut().ok_or("first phase is missing")?;
                *first
                    .get_mut("progress_percent")
                    .ok_or("progress is missing")? = serde_json::json!(101);
            }
        }
        let connection =
            rusqlite::Connection::open(temporary.path().join("state").join("cache.sqlite3"))?;
        connection.execute(
            "UPDATE checkpoints SET snapshot_json = ?1 WHERE key = ?2",
            rusqlite::params![value.to_string(), key.as_str()],
        )?;
        drop(connection);
        assert!(
            matches!(
                cache.read_checkpoint(&key),
                Err(CacheError::CorruptCheckpoint)
            ),
            "malformed phases must be rejected ({corruption})"
        );
    }
    Ok(())
}
