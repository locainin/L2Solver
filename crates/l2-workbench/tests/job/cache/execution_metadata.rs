use super::{cache_at, execution::limits, open_db, stage_key};
use crate::support::TestResult;
use l2_workbench::job::{
    Counter, Job, JobSnapshot, MemoryBudget, MemoryError,
    cache::{Cache, CacheError, ExecutionGeneration, Lease, StageKey},
};
use serde_json::{Value, json};

struct MetadataFixture {
    temporary: tempfile::TempDir,
    cache: Cache,
    key: StageKey,
    job: Job,
    snapshot: JobSnapshot,
    lease: Lease,
    generation: ExecutionGeneration,
}

impl MetadataFixture {
    fn new(name: &str, max_bytes: u64) -> TestResult<Self> {
        Self::new_with_budget(name, max_bytes, None)
    }

    fn new_with_budget(
        name: &str,
        max_bytes: u64,
        budget: Option<MemoryBudget>,
    ) -> TestResult<Self> {
        let temporary = tempfile::tempdir()?;
        let cache = cache_at(temporary.path(), max_bytes)?;
        if let Some(budget) = budget {
            cache.attach_memory_budget(budget)?;
        }
        let key = stage_key(name)?;
        let job = Job::new(name);
        let snapshot = job.snapshot()?;
        let mut lease = cache.lease(&key)?;
        let generation = lease.save_active_generation(&snapshot, limits(), |writer| {
            let (graph, blobs, executor) = writer.streams();
            graph.write_all(b"original graph")?;
            blobs.write_all(b"original blobs")?;
            executor.write_all(b"original executor")?;
            Ok(json!({"cursor": 1}))
        })?;
        Ok(Self {
            temporary,
            cache,
            key,
            job,
            snapshot,
            lease,
            generation,
        })
    }

    fn metadata(&self) -> TestResult<Value> {
        Ok(self
            .lease
            .load_active(limits())?
            .ok_or("missing generation")?
            .metadata()
            .clone())
    }
}

#[test]
fn typed_borrowed_metadata_and_saved_identity_round_trip() -> TestResult {
    #[derive(serde::Serialize)]
    struct Cursor<'a> {
        candidates: usize,
        cohort: &'a str,
    }

    let temporary = tempfile::tempdir()?;
    let cache = cache_at(temporary.path(), 64 * 1024)?;
    let key = stage_key("typed-metadata")?;
    let snapshot = Job::new("typed metadata").snapshot()?;
    let mut lease = cache.lease(&key)?;
    let first = Cursor {
        candidates: 3,
        cohort: "frozen cohort",
    };
    let mut generation = lease.save_active_generation(&snapshot, limits(), |writer| {
        let (graph, blobs, executor) = writer.streams();
        graph.write_all(b"graph")?;
        blobs.write_all(b"blob bytes")?;
        executor.write_all(b"queued executor")?;
        Ok(&first)
    })?;
    let active = lease.load_active(limits())?.ok_or("missing generation")?;
    assert_eq!(active.generation(), &generation);
    drop(active);

    lease.update_active_metadata(
        &mut generation,
        &snapshot,
        limits(),
        &Cursor {
            candidates: 7,
            cohort: "frozen cohort",
        },
    )?;
    let active = lease.load_active(limits())?.ok_or("missing generation")?;
    assert_eq!(active.generation(), &generation);
    assert_eq!(
        active.metadata(),
        &json!({"candidates": 7, "cohort": "frozen cohort"})
    );
    Ok(())
}

#[test]
fn changing_serialized_metadata_cannot_break_the_admitted_size() -> TestResult {
    struct Changing<'a> {
        calls: std::cell::Cell<usize>,
        larger: &'a str,
        large_first: bool,
    }

    impl serde::Serialize for Changing<'_> {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let calls = self.calls.get();
            self.calls.set(calls + 1);
            serializer.serialize_str(if (calls == 0) == self.large_first {
                self.larger
            } else {
                "small"
            })
        }
    }

    let mut fx = MetadataFixture::new_with_budget(
        "changing-typed-metadata",
        64 * 1024,
        Some(MemoryBudget::new(64 * 1024 * 1024)),
    )?;
    let larger = "x".repeat(4_096);
    for large_first in [false, true] {
        let changing = Changing {
            calls: std::cell::Cell::new(0),
            larger: &larger,
            large_first,
        };
        assert!(
            fx.lease
                .update_active_metadata(&mut fx.generation, &fx.snapshot, limits(), &changing)
                .is_err()
        );
        assert_eq!(fx.metadata()?, json!({"cursor": 1}));

        let changing = Changing {
            calls: std::cell::Cell::new(0),
            larger: &larger,
            large_first,
        };
        assert!(
            fx.lease
                .save_active_generation(&fx.snapshot, limits(), |_| Ok(changing))
                .is_err()
        );
        assert_eq!(fx.metadata()?, json!({"cursor": 1}));
    }
    Ok(())
}

#[test]
fn metadata_size_check_stops_serializing_when_the_limit_is_exceeded() -> TestResult {
    struct ManyValues {
        visited: std::cell::Cell<usize>,
    }

    impl serde::Serialize for ManyValues {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeSeq;
            let mut sequence = serializer.serialize_seq(None)?;
            for index in 0..100_000 {
                self.visited.set(index + 1);
                sequence.serialize_element(&0_u8)?;
            }
            sequence.end()
        }
    }

    struct InvalidValue;

    impl serde::Serialize for InvalidValue {
        fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("injected serialization failure"))
        }
    }

    let mut fx = MetadataFixture::new("bounded-metadata-serialization", 64 * 1024)?;
    let metadata = ManyValues {
        visited: std::cell::Cell::new(0),
    };
    let error = fx
        .lease
        .update_active_metadata(&mut fx.generation, &fx.snapshot, limits(), &metadata)
        .err()
        .ok_or("oversized metadata was accepted")?;
    let CacheError::MetadataTooLarge {
        limit_bytes,
        actual_bytes,
    } = &error
    else {
        return Err("oversized metadata produced the wrong error".into());
    };
    assert!(actual_bytes > limit_bytes);
    assert!(
        error
            .to_string()
            .contains(&format!("at least {actual_bytes}"))
    );
    assert!(metadata.visited.get() < 100_000);
    assert_eq!(fx.metadata()?, json!({"cursor": 1}));
    assert!(matches!(
        fx.lease
            .update_active_metadata(&mut fx.generation, &fx.snapshot, limits(), &InvalidValue),
        Err(CacheError::Json(_))
    ));
    assert_eq!(fx.metadata()?, json!({"cursor": 1}));
    Ok(())
}

#[test]
fn metadata_update_reuses_case_streams_and_restores_the_matching_snapshot() -> TestResult {
    let mut fx = MetadataFixture::new("metadata-update", 64 * 1024)?;
    let database = open_db(fx.temporary.path())?;
    let path: String = database.query_row(
        "SELECT relative_path FROM executions WHERE key = ?1",
        [fx.key.as_str()],
        |row| row.get(0),
    )?;
    let graph = fx
        .temporary
        .path()
        .join("cache/entries")
        .join(&path)
        .join("graph");
    let graph_before = std::fs::metadata(&graph)?;
    let old_usage = fx.cache.stats()?.entry_bytes;
    let old_envelope: i64 = database.query_row(
        "SELECT length(CAST(envelope_json AS BLOB)) FROM executions WHERE key = ?1",
        [fx.key.as_str()],
        |row| row.get(0),
    )?;
    fx.job.increment(Counter::CandidatesExamined, 23)?;
    let snapshot = fx.job.snapshot()?;
    fx.lease.update_active_metadata(
        &mut fx.generation,
        &snapshot,
        limits(),
        &json!({"cursor": 23}),
    )?;
    let graph_after = std::fs::metadata(&graph)?;
    assert_eq!(graph_after.modified()?, graph_before.modified()?);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(graph_after.ino(), graph_before.ino());
        assert_eq!(graph_after.dev(), graph_before.dev());
    }
    let mut restored = fx
        .lease
        .load_active(limits())?
        .ok_or("missing generation")?;
    assert_eq!(restored.generation(), &fx.generation);
    assert_eq!(restored.snapshot(), &snapshot);
    assert_eq!(restored.metadata(), &json!({"cursor": 23}));
    let mut graph_bytes = Vec::new();
    restored.streams().0.read_to_end(&mut graph_bytes)?;
    assert_eq!(graph_bytes, b"original graph");
    let new_envelope: i64 = database.query_row(
        "SELECT length(CAST(envelope_json AS BLOB)) FROM executions WHERE key = ?1",
        [fx.key.as_str()],
        |row| row.get(0),
    )?;
    assert_eq!(
        i128::from(fx.cache.stats()?.entry_bytes) - i128::from(old_usage),
        i128::from(new_envelope - old_envelope)
    );
    Ok(())
}

#[test]
fn memory_admission_failure_preserves_the_existing_metadata() -> TestResult {
    let fx = MetadataFixture::new("metadata-memory", 64 * 1024)?;
    let mut generation = fx.generation;
    let key = fx.key;
    let snapshot = fx.snapshot;
    let temporary = fx.temporary;
    drop((fx.lease, fx.cache));

    let cache = cache_at(temporary.path(), 64 * 1024)?;
    let mut lease = cache.lease(&key)?;
    let budget = MemoryBudget::new(1);
    cache.attach_memory_budget(budget.clone())?;
    assert!(matches!(
        lease.update_active_metadata(&mut generation, &snapshot, limits(), &json!({"cursor": 2})),
        Err(CacheError::Memory(MemoryError::Limit { .. }))
    ));
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    drop((lease, cache));
    let unbudgeted = cache_at(temporary.path(), 64 * 1024)?;
    assert_eq!(
        unbudgeted
            .lease(&key)?
            .load_active(limits())?
            .ok_or("prior generation was lost")?
            .metadata(),
        &json!({"cursor": 1})
    );
    Ok(())
}

#[test]
fn failed_metadata_update_and_stale_generation_preserve_the_committed_state() -> TestResult {
    let mut fx = MetadataFixture::new("metadata-failure", 64 * 1024)?;
    let database = open_db(fx.temporary.path())?;
    // Reject the second row update after the execution row has already changed in the transaction
    database.execute_batch("CREATE TRIGGER reject_metadata BEFORE UPDATE ON checkpoints BEGIN SELECT RAISE(ABORT, 'injected failure'); END;")?;
    fx.job.increment(Counter::CandidatesExamined, 2)?;
    let later = fx.job.snapshot()?;
    assert!(
        fx.lease
            .update_active_metadata(&mut fx.generation, &later, limits(), &json!({"cursor": 2}))
            .is_err()
    );
    let restored = fx
        .lease
        .load_active(limits())?
        .ok_or("missing generation")?;
    assert_eq!(restored.metadata(), &json!({"cursor": 1}));
    assert_eq!(restored.snapshot(), &fx.snapshot);
    drop(restored);
    database.execute_batch("DROP TRIGGER reject_metadata;")?;
    fx.lease
        .save_active(&fx.snapshot, limits(), |_| Ok(json!({"cursor": 3})))?;
    assert!(
        fx.lease
            .update_active_metadata(
                &mut fx.generation,
                &fx.snapshot,
                limits(),
                &json!({"cursor": 4})
            )
            .is_err()
    );
    assert_eq!(fx.metadata()?, json!({"cursor": 3}));
    Ok(())
}

#[test]
fn quota_and_size_rejections_preserve_previous_metadata_and_usage() -> TestResult {
    for (name, max_bytes, payload_len, expect_quota) in [
        ("metadata-quota", 4_096, 5_000, true),
        ("metadata-bound", 64 * 1024, 10_000, false),
    ] {
        let mut fx = MetadataFixture::new(name, max_bytes)?;
        let old_usage = fx.cache.stats()?.entry_bytes;
        let err = fx
            .lease
            .update_active_metadata(
                &mut fx.generation,
                &fx.snapshot,
                limits(),
                &json!({"cursor": "x".repeat(payload_len)}),
            )
            .err()
            .ok_or("oversized/quota update was accepted")?;
        if expect_quota {
            assert!(matches!(err, CacheError::QuotaExceeded { .. }));
        }
        assert_eq!(fx.cache.stats()?.entry_bytes, old_usage);
        assert_eq!(fx.metadata()?, json!({"cursor": 1}));
    }
    Ok(())
}

#[test]
fn stale_and_repeated_metadata_revisions_cannot_overwrite_current() -> TestResult {
    let mut fx = MetadataFixture::new("metadata-revision", 64 * 1024)?;
    let mut stale = fx.generation.clone();
    fx.lease.update_active_metadata(
        &mut fx.generation,
        &fx.snapshot,
        limits(),
        &json!({"cursor": 2}),
    )?;
    assert!(
        fx.lease
            .update_active_metadata(&mut stale, &fx.snapshot, limits(), &json!({"cursor": 3}))
            .is_err(),
        "a prior metadata revision must not replace a newer cursor"
    );
    // Returning to the original cursor value still leaves the old revision stale
    fx.lease.update_active_metadata(
        &mut fx.generation,
        &fx.snapshot,
        limits(),
        &json!({"cursor": 1}),
    )?;
    assert!(
        fx.lease
            .update_active_metadata(&mut stale, &fx.snapshot, limits(), &json!({"cursor": 3}))
            .is_err(),
        "an earlier revision must stay invalid even if its contents recur"
    );
    fx.lease.update_active_metadata(
        &mut fx.generation,
        &fx.snapshot,
        limits(),
        &json!({"cursor": 4}),
    )?;
    assert_eq!(fx.metadata()?, json!({"cursor": 4}));
    Ok(())
}

#[test]
fn legacy_envelope_is_upgraded_and_rejects_an_inconsistent_revision() -> TestResult {
    let mut fx = MetadataFixture::new("metadata-legacy-envelope", 64 * 1024)?;
    let database = open_db(fx.temporary.path())?;
    let encoded: String = database.query_row(
        "SELECT envelope_json FROM executions WHERE key = ?1",
        [fx.key.as_str()],
        |row| row.get(0),
    )?;
    let mut legacy: Value = serde_json::from_str(&encoded)?;
    *legacy
        .get_mut("version")
        .ok_or("missing envelope version")? = json!(1);
    legacy
        .as_object_mut()
        .ok_or("envelope must be an object")?
        .remove("revision");
    replace_envelope(&database, fx.key.as_str(), &legacy)?;

    let active = fx
        .lease
        .load_active(limits())?
        .ok_or("missing legacy generation")?;
    let mut generation = active.generation().clone();
    drop(active);
    fx.lease.update_active_metadata(
        &mut generation,
        &fx.snapshot,
        limits(),
        &json!({"cursor": 2}),
    )?;
    let encoded: String = database.query_row(
        "SELECT envelope_json FROM executions WHERE key = ?1",
        [fx.key.as_str()],
        |row| row.get(0),
    )?;
    let mut upgraded: Value = serde_json::from_str(&encoded)?;
    assert_eq!(upgraded.get("version"), Some(&json!(3)));
    assert_eq!(upgraded.get("revision"), Some(&json!(1)));
    *upgraded
        .get_mut("version")
        .ok_or("missing upgraded envelope version")? = json!(1);
    replace_envelope(&database, fx.key.as_str(), &upgraded)?;
    assert!(fx.lease.load_active(limits()).is_err());
    Ok(())
}

fn replace_envelope(database: &rusqlite::Connection, key: &str, envelope: &Value) -> TestResult {
    let encoded = serde_json::to_string(envelope)?;
    database.execute(
        "UPDATE executions SET bytes = bytes - length(CAST(envelope_json AS BLOB)) + length(CAST(?1 AS BLOB)), envelope_json = ?1 WHERE key = ?2",
        (&encoded, key),
    )?;
    Ok(())
}
