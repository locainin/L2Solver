//! Exercise checkpoint snapshot writes through the real quota ledger

use super::test_support::{MIB, TestResult, open_cache, stage_key};
use crate::case_snapshot;
use l2_workbench::{
    evidence::{Case, CaseSnapshotLimits, CaseSnapshotUsage, EvidenceError},
    job::{
        Job, JobError, JobSnapshot, MemoryBudget, MemoryClass, MemoryError,
        cache::{CacheError, CacheReadPolicy, ExecutionCheckpointLimits, Lease, StageStatus},
    },
};
use serde_json::json;
use std::{
    cell::Cell,
    error::Error,
    io::{self, Write},
    sync::mpsc,
    time::Duration,
};

fn single_blob_case(kind: &str, bytes: &[u8]) -> TestResult<Case> {
    let mut case = Case::new();
    case.add_bytes_node(kind, bytes, Vec::new(), json!({}))?;
    Ok(case)
}

fn many_small_blobs() -> TestResult<Case> {
    let mut case = Case::new();
    for index in 0_u64..1024 {
        let mut bytes = [0x5a; 128];
        bytes
            .get_mut(..8)
            .ok_or("blob fixture too small")?
            .copy_from_slice(&index.to_le_bytes());
        case.add_bytes_node("sample", &bytes, Vec::new(), json!({}))?;
    }
    Ok(case)
}

const fn store_limits() -> ExecutionCheckpointLimits {
    ExecutionCheckpointLimits {
        max_encoded_bytes: 4 * MIB,
        max_executor_bytes: MIB,
        max_metadata_bytes: MIB,
    }
}

fn write_streams(
    graph: &mut dyn Write,
    blobs: &mut dyn Write,
    case: &Case,
    limit: u64,
    job: Option<&Job>,
    memory: Option<&MemoryBudget>,
) -> Result<CaseSnapshotUsage, Box<dyn Error>> {
    case_snapshot::with_cancellation(job, |cancellation| {
        case_snapshot::write_streams(
            graph,
            blobs,
            case,
            CaseSnapshotLimits::new(limit, limit),
            memory,
            cancellation,
        )
    })
}

fn save_test_case(
    lease: &mut Lease,
    snapshot: &JobSnapshot,
    case: &Case,
) -> Result<(), CacheError> {
    lease.save_active(snapshot, store_limits(), |writer| {
        let (graph, blobs, _) = writer.streams();
        let usage = write_streams(graph, blobs, case, MIB, None, None)
            .map_err(|_| CacheError::CorruptCheckpoint)?;
        Ok(json!({ "usage": usage }))
    })
}

type ActiveStreams = (CaseSnapshotUsage, Vec<u8>, Vec<u8>, Vec<u8>);

fn read_active_streams(lease: &Lease) -> TestResult<ActiveStreams> {
    let mut active = lease
        .load_active(store_limits())?
        .ok_or("checkpoint not committed")?;
    let usage: CaseSnapshotUsage = serde_json::from_value(
        active
            .metadata()
            .get("usage")
            .ok_or("missing usage")?
            .clone(),
    )?;
    let (graph, blobs, state) = active.streams();
    let (mut g, mut b, mut s) = (Vec::new(), Vec::new(), Vec::new());
    graph.read_to_end(&mut g)?;
    blobs.read_to_end(&mut b)?;
    state.read_to_end(&mut s)?;
    Ok((usage, g, b, s))
}

#[test]
fn checkpoint_batches_small_blobs_without_repeated_quota_updates() -> TestResult {
    let root = tempfile::tempdir()?;
    let cache = open_cache(root.path(), 8 * MIB)?;
    let db = rusqlite::Connection::open(root.path().join("state/cache.sqlite3"))?;
    db.execute_batch(
        "CREATE TABLE reservation_audit (updates INTEGER NOT NULL);
         INSERT INTO reservation_audit VALUES (0);
         CREATE TRIGGER count_refills AFTER UPDATE OF bytes ON execution_reservations
         BEGIN UPDATE reservation_audit SET updates = updates + 1; END;",
    )?;
    let limits = CaseSnapshotLimits::new(4 * MIB, 4 * MIB);
    let case = many_small_blobs()?;
    let (mut exp_graph, mut exp_blobs) = (Vec::new(), Vec::new());
    let exp_usage = case.write_snapshot(&mut exp_graph, &mut exp_blobs, limits)?;
    let (memory, job) = (
        MemoryBudget::new(16 * MIB),
        Job::new("small blob checkpoint"),
    );
    let mut lease = cache.lease(&stage_key("small_blob_snapshot", "c", &json!({}))?)?;
    lease.save_active(&job.snapshot()?, store_limits(), |writer| {
        let usage = case_snapshot::with_cancellation(Some(&job), |cancellation| {
            let (graph, blobs, state) = writer.streams();
            let usage = case_snapshot::write_streams(
                graph,
                blobs,
                &case,
                limits,
                Some(&memory),
                cancellation,
            )?;
            cancellation.wrap(state).write_all(b"cursor")?;
            Ok(usage)
        })
        .map_err(|_| CacheError::CorruptCheckpoint)?;
        Ok(json!({ "usage": usage }))
    })?;
    let updates: u64 = db.query_row("SELECT updates FROM reservation_audit", [], |row| {
        row.get(0)
    })?;
    assert!(
        updates <= 20,
        "small blobs required {updates} reservation updates"
    );
    let (usage, g, b, s) = read_active_streams(&lease)?;
    assert_eq!(
        (usage, g.as_slice(), b.as_slice(), s.as_slice()),
        (
            exp_usage,
            exp_graph.as_slice(),
            exp_blobs.as_slice(),
            b"cursor".as_slice()
        )
    );
    let restored = case_snapshot::read_streams(
        &mut g.as_slice(),
        &mut b.as_slice(),
        usage,
        limits,
        Some(&memory),
    )?;
    assert_eq!(restored, case);
    drop(restored);
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn insufficient_snapshot_memory_fails_before_writing() -> TestResult {
    let case = single_blob_case("sample", &[1; 128])?;
    for (limit, used, requested) in [
        (16 * 1024, 0, 32 * 1024),
        (2 * MIB + 16 * 1024, 32 * 1024, 2 * MIB),
    ] {
        let budget = MemoryBudget::new(limit);
        let (mut graph, mut blobs) = (Vec::new(), Vec::new());
        let err = write_streams(&mut graph, &mut blobs, &case, MIB, None, Some(&budget))
            .err()
            .ok_or("snapshot succeeded with insufficient memory")?;
        assert_eq!(
            crate::memory_error::find(err.as_ref()),
            Some(MemoryError::Limit {
                limit,
                used,
                requested
            })
        );
        assert!(graph.is_empty() && blobs.is_empty() && budget.snapshot()?.used_bytes == 0);
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteFault {
    Error,
    ErrorAndCancel,
    Flush,
    Zero,
    Cancel,
}

struct FaultWriter<'a> {
    inner: &'a mut dyn Write,
    job: &'a Job,
    attempts: &'a Cell<usize>,
    flush_attempts: &'a Cell<usize>,
    fault: WriteFault,
}

fn injected_storage_error() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::ENOSPC)
    }
    #[cfg(not(unix))]
    {
        io::Error::other("injected storage failure")
    }
}

impl Write for FaultWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let attempt = self.attempts.get();
        self.attempts.set(attempt + 1);
        if attempt == 0 {
            match self.fault {
                WriteFault::Error => return Err(injected_storage_error()),
                WriteFault::ErrorAndCancel => {
                    self.job.request_cancel();
                    return Err(injected_storage_error());
                }
                WriteFault::Zero => return Ok(0),
                WriteFault::Cancel => {
                    let first = bytes
                        .get(..bytes.len().min(1))
                        .ok_or_else(|| io::Error::other("bad range"))?;
                    let written = self.inner.write(first)?;
                    self.job.request_cancel();
                    return Ok(written);
                }
                WriteFault::Flush => {}
            }
        }
        self.inner.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_attempts.set(self.flush_attempts.get() + 1);
        if self.fault == WriteFault::Flush {
            return Err(injected_storage_error());
        }
        self.inner.flush()
    }
}

fn assert_snapshot_failure(fault: WriteFault, failure: &(dyn Error + 'static)) -> TestResult {
    match fault {
        WriteFault::Error | WriteFault::ErrorAndCancel | WriteFault::Flush => {
            let err = crate::memory_error::find_map(failure, |c| {
                c.downcast_ref::<io::Error>()
                    .map(|e| (e.kind(), e.raw_os_error()))
            })
            .ok_or("storage error was not preserved")?;
            #[cfg(unix)]
            assert_eq!(err.1, Some(libc::ENOSPC));
            #[cfg(not(unix))]
            assert_eq!(err.0, io::ErrorKind::Other);
        }
        WriteFault::Cancel => assert_eq!(
            failure.downcast_ref::<JobError>(),
            Some(&JobError::Cancelled)
        ),
        WriteFault::Zero => return Err("unexpected write-zero fixture".into()),
    }
    Ok(())
}

#[test]
fn failed_or_cancelled_snapshot_does_not_retry_and_preserves_previous_generation() -> TestResult {
    let case = single_blob_case("sample", &[2; 128])?;
    for fault in [
        WriteFault::Error,
        WriteFault::ErrorAndCancel,
        WriteFault::Flush,
        WriteFault::Cancel,
    ] {
        let root = tempfile::tempdir()?;
        let cache = open_cache(root.path(), 8 * MIB)?;
        let mut lease = cache.lease(&stage_key("failed_buffered_snapshot", "c", &json!({}))?)?;
        let baseline = Job::new("previous checkpoint").snapshot()?;
        lease.save_active(&baseline, store_limits(), |w| {
            w.streams().2.write_all(b"previous")?;
            Ok(json!({ "generation": 1 }))
        })?;
        let prior_bytes = cache.stats()?.entry_bytes;
        let (job, memory) = (Job::new("failed checkpoint"), MemoryBudget::new(16 * MIB));
        let (attempts, flush_attempts) = (Cell::new(0), Cell::new(0));
        let mut failure = None;
        let res = lease.save_active(&baseline, store_limits(), |w| {
            let (graph, blobs, _) = w.streams();
            let mut injected = FaultWriter {
                inner: blobs,
                job: &job,
                attempts: &attempts,
                flush_attempts: &flush_attempts,
                fault,
            };
            match write_streams(graph, &mut injected, &case, MIB, Some(&job), Some(&memory)) {
                Ok(_) => Ok(json!({ "generation": 2 })),
                Err(error) => {
                    failure = Some(error);
                    Err(CacheError::CorruptCheckpoint)
                }
            }
        });
        assert!(matches!(res, Err(CacheError::CorruptCheckpoint)));
        assert_snapshot_failure(fault, failure.ok_or("failure not captured")?.as_ref())?;
        assert_eq!(attempts.get(), 1);
        if fault == WriteFault::Flush {
            assert_eq!(flush_attempts.get(), 1);
        }
        assert_eq!(
            (cache.stats()?.entry_bytes, memory.snapshot()?.used_bytes),
            (prior_bytes, 0)
        );
        let mut active = lease.load_active(store_limits())?.ok_or("previous lost")?;
        assert_eq!(active.metadata(), &json!({ "generation": 1 }));
        let mut state = Vec::new();
        active.streams().2.read_to_end(&mut state)?;
        assert_eq!(state, b"previous");
    }
    Ok(())
}

#[test]
fn graph_writer_failure_does_not_retry_when_the_encoder_drops() -> TestResult {
    let case = many_small_blobs()?;
    for fault in [WriteFault::Error, WriteFault::Zero] {
        let (job, attempts, flush_attempts) =
            (Job::new("graph write failure"), Cell::new(0), Cell::new(0));
        let mut sink = io::sink();
        let mut graph = FaultWriter {
            inner: &mut sink,
            job: &job,
            attempts: &attempts,
            flush_attempts: &flush_attempts,
            fault,
        };
        let err = write_streams(
            &mut graph,
            &mut io::sink(),
            &case,
            4 * MIB,
            Some(&job),
            None,
        )
        .err()
        .ok_or("graph writer fault lost")?;
        assert_eq!(
            err.downcast_ref::<EvidenceError>(),
            Some(&EvidenceError::WriteFailed)
        );
        assert_eq!(attempts.get(), 1);
    }
    Ok(())
}

struct ObserveFlushMemory<'a> {
    budget: &'a MemoryBudget,
    observed: &'a Cell<Option<u64>>,
}

impl Write for ObserveFlushMemory<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.observed.set(Some(
            self.budget
                .snapshot()
                .map_err(io::Error::other)?
                .used(MemoryClass::Cache),
        ));
        Ok(())
    }
}

#[test]
fn codec_scratch_is_released_before_the_final_blob_flush() -> TestResult {
    let case = single_blob_case("sample", &[5; 128])?;
    let (budget, observed) = (MemoryBudget::new(8 * MIB), Cell::new(None));
    let mut blobs = ObserveFlushMemory {
        budget: &budget,
        observed: &observed,
    };
    write_streams(&mut io::sink(), &mut blobs, &case, MIB, None, Some(&budget))?;
    let during = observed.get().ok_or("blob stream was not flushed")?;
    assert!(during > 0 && during < 2 * MIB && budget.snapshot()?.used_bytes == 0);
    Ok(())
}

#[test]
fn buffered_small_snapshot_does_not_evict_for_unused_quota() -> TestResult {
    let key = stage_key("small_buffered_snapshot", "c", &json!({}))?;
    let snapshot = Job::new("small checkpoint").snapshot()?;
    let case = single_blob_case("sample", &[4; 128])?;
    let probe_root = tempfile::tempdir()?;
    let probe = open_cache(probe_root.path(), 8 * MIB)?;
    let mut probe_lease = probe.lease(&key)?;
    save_test_case(&mut probe_lease, &snapshot, &case)?;
    drop(probe_lease);
    let checkpoint_bytes = probe.stats()?.entry_bytes;
    assert!(checkpoint_bytes + 1 < 4_096);
    let quota = 5_000 + checkpoint_bytes + 1;

    let root = tempfile::tempdir()?;
    let cache = open_cache(root.path(), quota)?;
    let existing_key = stage_key("existing_result", "c", &json!({}))?;
    let existing = cache.lease(&existing_key)?;
    std::fs::write(existing.directory().join("result"), [3; 5_000])?;
    drop(existing.commit(StageStatus::Complete, json!({}))?);
    let mut lease = cache.lease(&key)?;
    save_test_case(&mut lease, &snapshot, &case)?;
    assert!(
        cache
            .lookup(&existing_key, CacheReadPolicy::CompleteOnly)?
            .is_some()
    );
    assert_eq!(cache.stats()?.entry_bytes, quota - 1);
    Ok(())
}

struct PauseAfterWrite<'a> {
    inner: &'a mut dyn Write,
    ready: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
    paused: bool,
}

impl Write for PauseAfterWrite<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(bytes)?;
        if !self.paused {
            self.paused = true;
            self.ready
                .send(())
                .map_err(|_| io::Error::other("observer disconnected"))?;
            self.release
                .recv()
                .map_err(|_| io::Error::other("release disconnected"))?;
        }
        Ok(written)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[test]
fn concurrent_buffered_snapshots_cannot_overcommit_tight_quota() -> TestResult {
    let root = tempfile::tempdir()?;
    let cache = open_cache(root.path(), 20_000)?;
    let first_key = stage_key("first_buffered_writer", "c", &json!({}))?;
    let second_key = stage_key("second_buffered_writer", "c", &json!({}))?;
    let first_case = single_blob_case("first", &[1; 12_000])?;
    let second_case = single_blob_case("second", &[2; 12_000])?;
    let ((ready_tx, ready_rx), (release_tx, release_rx)) = (mpsc::channel(), mpsc::channel());
    let first_cache = cache.clone();
    let writer = std::thread::spawn(move || -> Result<(), CacheError> {
        let mut lease = first_cache.lease(&first_key)?;
        let snap = Job::new("first")
            .snapshot()
            .map_err(|_| CacheError::InvalidInput("snap"))?;
        lease.save_active(&snap, store_limits(), |w| {
            let (graph, blobs, _) = w.streams();
            let mut paused = PauseAfterWrite {
                inner: blobs,
                ready: ready_tx,
                release: release_rx,
                paused: false,
            };
            let usage = write_streams(graph, &mut paused, &first_case, MIB, None, None)
                .map_err(|_| CacheError::CorruptCheckpoint)?;
            Ok(json!({ "usage": usage }))
        })
    });
    ready_rx.recv_timeout(Duration::from_secs(20))?;
    assert!((12_000..=20_000).contains(&cache.stats()?.entry_bytes));
    let mut second = cache.lease(&second_key)?;
    let second_result = save_test_case(&mut second, &Job::new("second").snapshot()?, &second_case);
    release_tx.send(())?;
    writer.join().map_err(|_| "checkpoint writer panicked")??;
    assert!(matches!(
        second_result,
        Err(CacheError::QuotaExceeded { .. })
    ));
    assert!(cache.stats()?.entry_bytes <= 20_000);
    Ok(())
}
