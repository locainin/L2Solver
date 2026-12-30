use super::super::processing::{classify_worker_error, process_ordered};
use l2_workbench::{evidence::EvidenceError, job::MemoryError};
use std::{
    error::Error,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::Duration,
};

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn fatal_precedence() -> TestResult {
    for invariant in [false, true] {
        let pool = rayon::ThreadPoolBuilder::new().num_threads(2).build()?;
        let (failed, receiver) = mpsc::channel();
        let receiver = Mutex::new(receiver);
        let result = process_ordered(
            &pool,
            vec![0, 1],
            |_, _| Ok(Some(())),
            |index, ()| -> Result<(), Box<dyn Error + Send + Sync>> {
                if index == 0 {
                    receiver
                        .lock()
                        .map_err(|error| error.to_string())?
                        .recv_timeout(Duration::from_secs(3))?;
                    return Err(
                        classify_worker_error(&l2_workbench::job::JobError::Cancelled).into(),
                    );
                }
                failed.send(())?;
                let fatal: Box<dyn Error + Send + Sync> = if invariant {
                    l2_workbench::job::JobError::LockPoisoned.into()
                } else {
                    std::io::Error::from_raw_os_error(libc::ENOSPC).into()
                };
                Err(classify_worker_error(fatal.as_ref()).into())
            },
            |()| Ok(()),
        );
        let error = result.err().ok_or("worker failure was lost")?;
        if invariant {
            assert_eq!(
                crate::memory_error::find_map(error.as_ref(), |cause| {
                    cause.downcast_ref::<l2_workbench::job::JobError>().copied()
                }),
                Some(l2_workbench::job::JobError::LockPoisoned)
            );
        } else {
            assert_eq!(
                crate::memory_error::find_map(error.as_ref(), |cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .and_then(std::io::Error::raw_os_error)
                }),
                Some(libc::ENOSPC)
            );
        }
    }
    Ok(())
}

#[test]
fn worker_io_cause() {
    let errors = [
        (
            std::io::Error::other(std::io::Error::from_raw_os_error(libc::ENOSPC)),
            std::io::ErrorKind::StorageFull,
            Some(libc::ENOSPC),
        ),
        (
            std::io::Error::other(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "access denied",
            )),
            std::io::ErrorKind::PermissionDenied,
            None,
        ),
    ];
    for (error, expected_kind, expected_code) in errors {
        let classified = classify_worker_error(&error);
        let actual = crate::memory_error::find_map(&classified, |cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .map(|error| (error.kind(), error.raw_os_error()))
        });
        assert_eq!(actual, Some((expected_kind, expected_code)));
    }
}

#[test]
fn cancellation_only() -> TestResult {
    let pool = rayon::ThreadPoolBuilder::new().num_threads(2).build()?;
    let result = process_ordered(
        &pool,
        vec![0, 1],
        |_, _| Ok(Some(())),
        |_, ()| Err::<(), _>(l2_workbench::job::JobError::Cancelled),
        |()| Ok(()),
    );
    assert_eq!(
        result
            .err()
            .ok_or("cancellation was lost")?
            .downcast_ref::<l2_workbench::job::JobError>(),
        Some(&l2_workbench::job::JobError::Cancelled)
    );
    Ok(())
}

struct RetainedCase {
    index: usize,
    drops: Arc<AtomicUsize>,
}

impl Drop for RetainedCase {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn completed_prefix_is_emitted_and_released_before_later_work_finishes() -> TestResult {
    let pool = rayon::ThreadPoolBuilder::new().num_threads(2).build()?;
    let drops = Arc::new(AtomicUsize::new(0));
    let (release_later, receiver) = mpsc::channel();
    let receiver = Mutex::new(receiver);
    let mut emitted = Vec::new();

    process_ordered(
        &pool,
        vec![0, 1],
        |_, _| Ok(Some(())),
        |index, ()| {
            if index == 1 {
                receiver
                    .lock()
                    .map_err(|error| error.to_string())?
                    .recv_timeout(Duration::from_secs(3))
                    .map_err(|error| error.to_string())?;
                if drops.load(Ordering::SeqCst) != 1 {
                    return Err("the emitted Case was still retained".to_owned());
                }
            }
            Ok(RetainedCase {
                index,
                drops: Arc::clone(&drops),
            })
        },
        |case| {
            let index = case.index;
            emitted.push(index);
            drop(case);
            if index == 0 {
                release_later.send(())?;
            }
            Ok(())
        },
    )?;
    assert_eq!(emitted, [0, 1]);
    assert_eq!(drops.load(Ordering::SeqCst), 2);
    Ok(())
}

#[test]
fn earliest_input_failure_wins_even_when_a_later_failure_finishes_first() -> TestResult {
    let pool = rayon::ThreadPoolBuilder::new().num_threads(3).build()?;
    let (later_done, receiver) = mpsc::channel();
    let receiver = Mutex::new(receiver);
    let mut emitted = Vec::new();
    let result = process_ordered(
        &pool,
        vec![0, 1, 2],
        |_, _| Ok(Some(())),
        |index, ()| match index {
            1 => {
                receiver
                    .lock()
                    .map_err(|error| error.to_string())?
                    .recv_timeout(Duration::from_secs(3))
                    .map_err(|error| error.to_string())?;
                Err("first input failure".to_owned())
            }
            2 => {
                later_done.send(()).map_err(|error| error.to_string())?;
                Err("later input failure".to_owned())
            }
            _ => Ok(index),
        },
        |index| {
            emitted.push(index);
            Ok(())
        },
    );
    assert_eq!(
        result.err().map(|error| error.to_string()),
        Some("first input failure".to_owned())
    );
    assert_eq!(emitted, [0]);
    Ok(())
}

#[test]
fn ordered_collection_rejects_a_nested_pool_worker_before_starting_tasks() -> TestResult {
    let pool = rayon::ThreadPoolBuilder::new().num_threads(2).build()?;
    let started = AtomicUsize::new(0);
    let result = pool.install(|| {
        process_ordered(
            &pool,
            vec![0],
            |_, _| Ok(Some(())),
            |index, ()| {
                started.fetch_add(1, Ordering::SeqCst);
                Ok::<_, String>(index)
            },
            |_| Ok(()),
        )
        .err()
        .map(|error| error.to_string())
    });
    assert_eq!(
        result.as_deref(),
        Some("ordered collection cannot run inside its recovery pool")
    );
    assert_eq!(started.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn worker_error_keeps_the_typed_memory_limit_inside_nested_causes() -> TestResult {
    let pool = rayon::ThreadPoolBuilder::new().num_threads(2).build()?;
    let expected = MemoryError::Limit {
        limit: 12,
        used: 9,
        requested: 4,
    };
    let nested = std::io::Error::other(EvidenceError::Memory(expected));
    let classified = classify_worker_error(&nested);
    let result = process_ordered(
        &pool,
        vec![classified],
        |_, _| Ok(Some(())),
        |error, ()| Err::<(), _>(error),
        |()| Ok(()),
    );
    let error = result.err().ok_or("memory pressure should fail")?;
    assert_eq!(crate::memory_error::find(error.as_ref()), Some(expected));
    Ok(())
}

#[test]
fn memory_cancellation_remains_distinct_from_a_limit_failure() -> TestResult {
    let nested = std::io::Error::other(EvidenceError::Memory(MemoryError::Cancelled));
    let classified = classify_worker_error(&nested);
    let error = classified.source().ok_or("missing cancellation cause")?;
    assert_eq!(
        error.downcast_ref::<MemoryError>(),
        Some(&MemoryError::Cancelled)
    );
    assert!(crate::memory_error::find(&std::io::Error::other("limit")).is_none());
    Ok(())
}

#[test]
fn worker_error_keeps_wrapped_job_failures_typed() {
    for expected in [
        l2_workbench::job::JobError::Cancelled,
        l2_workbench::job::JobError::LockPoisoned,
    ] {
        let nested = std::io::Error::other(expected);
        let classified = classify_worker_error(&nested);
        assert_eq!(
            classified
                .source()
                .and_then(|error| error.downcast_ref::<l2_workbench::job::JobError>()),
            Some(&expected)
        );
    }
}

#[test]
fn ordered_collection_preserves_typed_worker_failures() -> TestResult {
    let pool = rayon::ThreadPoolBuilder::new().num_threads(2).build()?;
    let expected = MemoryError::Limit {
        limit: 20,
        used: 14,
        requested: 7,
    };
    let result = process_ordered(
        &pool,
        vec![0],
        |_, _| Ok(Some(())),
        |_, ()| Err::<(), _>(expected),
        |()| Ok(()),
    );
    let error = result.err().ok_or("memory pressure should fail")?;
    assert_eq!(error.downcast_ref::<MemoryError>(), Some(&expected));
    Ok(())
}

#[test]
fn admission_waits_for_released_prefix_bytes_instead_of_failing_the_next_case() -> TestResult {
    use l2_workbench::job::{MemoryBudget, MemoryClass};
    let pool = rayon::ThreadPoolBuilder::new().num_threads(4).build()?;
    let memory = MemoryBudget::new(32 * 1024);
    let mut emitted = Vec::new();
    process_ordered(
        &pool,
        vec![0, 1, 2],
        |_, active| match memory.try_working_set(20 * 1024) {
            Ok(work) => Ok(Some(work)),
            Err(MemoryError::Limit { .. }) if active > 0 => Ok(None),
            Err(error) => Err(error.into()),
        },
        |index, work| {
            let retained = work.budget().try_reserve(MemoryClass::Case, 20 * 1024)?;
            Ok::<_, MemoryError>((index, retained))
        },
        |(index, retained)| {
            emitted.push(index);
            drop(retained);
            Ok(())
        },
    )?;
    assert_eq!(emitted, [0, 1, 2]);
    let snapshot = memory.snapshot()?;
    assert_eq!(snapshot.used_bytes, 0);
    assert_eq!(snapshot.working_sets.peak_active_cases, 1);
    assert_eq!(snapshot.working_sets.admitted_cases, 3);
    assert!(snapshot.working_sets.admission_denials > 0);
    Ok(())
}

#[test]
fn later_admission_failure_does_not_hide_an_earlier_worker_failure() -> TestResult {
    let pool = rayon::ThreadPoolBuilder::new().num_threads(2).build()?;
    let outcome = process_ordered(
        &pool,
        vec![0, 1],
        |index, _| {
            if *index == 1 {
                return Err("later admission failure".into());
            }
            Ok(Some(()))
        },
        |_, ()| Err::<(), _>("earlier worker failure".to_owned()),
        |()| Ok(()),
    );
    assert_eq!(
        outcome.err().ok_or("failure was lost")?.to_string(),
        "earlier worker failure"
    );
    Ok(())
}

#[test]
fn no_admissible_worker_reports_a_resource_failure_without_starting_work() -> TestResult {
    let pool = rayon::ThreadPoolBuilder::new().num_threads(2).build()?;
    let started = AtomicUsize::new(0);
    let outcome = process_ordered(
        &pool,
        vec![0],
        |_, _| Ok(None::<()>),
        |_, ()| {
            started.fetch_add(1, Ordering::SeqCst);
            Ok::<_, String>(())
        },
        |()| Ok(()),
    );
    assert!(
        outcome
            .err()
            .ok_or("blocked admission was ignored")?
            .to_string()
            .contains("no recovery worker can be admitted")
    );
    assert_eq!(started.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
#[expect(
    clippy::panic,
    reason = "An injected worker panic verifies collector wakeup"
)]
fn worker_panic_wakes_the_collector_while_later_admission_is_blocked() -> TestResult {
    let pool = rayon::ThreadPoolBuilder::new().num_threads(2).build()?;
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        process_ordered(
            &pool,
            vec![0, 1],
            |index, _| Ok((*index == 0).then_some(())),
            |_, ()| -> Result<(), String> {
                panic!("worker failure while admission remains open");
            },
            |()| Ok(()),
        )
        .err()
        .map(|error| error.to_string())
    }));
    let failure = outcome
        .err()
        .ok_or("worker panic did not reach the collector")?;
    assert_eq!(
        failure.downcast_ref::<&str>().copied(),
        Some("worker failure while admission remains open")
    );
    Ok(())
}

#[test]
fn queued_native_case_bytes_flush_a_batch_before_the_requested_worker_count() -> TestResult {
    use l2_workbench::job::{MemoryBudget, MemoryClass};
    let memory = MemoryBudget::new(512 * 1024 * 1024);
    let retained = memory.try_reserve(MemoryClass::Case, 128 * 1024 * 1024)?;
    let mut batch = [batch_case(&memory, 0)?];
    assert!(super::super::processing::batch_ready(
        &mut batch,
        20,
        Some(&memory)
    )?);
    assert!(!super::super::processing::batch_ready(
        &mut [],
        20,
        Some(&memory)
    )?);
    drop(retained);
    assert!(!super::super::processing::batch_ready(
        &mut batch,
        20,
        Some(&memory)
    )?);
    Ok(())
}

#[test]
fn shared_capture_index_bytes_do_not_count_as_queued_case_bytes() -> TestResult {
    use l2_workbench::job::{MemoryBudget, MemoryClass};
    let memory = MemoryBudget::new(512 * 1024 * 1024);
    let index = memory.try_reserve(MemoryClass::Base, 160 * 1024 * 1024)?;
    let mut single = [batch_case(&memory, 0)?];
    let mut full = [
        batch_case(&memory, 0)?,
        batch_case(&memory, 0)?,
        batch_case(&memory, 0)?,
        batch_case(&memory, 0)?,
    ];
    assert!(!super::super::processing::batch_ready(
        &mut single,
        4,
        Some(&memory)
    )?);
    assert!(super::super::processing::batch_ready(
        &mut full,
        4,
        Some(&memory)
    )?);
    drop(index);
    Ok(())
}

fn batch_case(
    memory: &l2_workbench::job::MemoryBudget,
    payload_bytes: usize,
) -> Result<crate::export::processing::PendingCase, Box<dyn Error>> {
    batch_case_with_kind(memory, payload_bytes, "opaque")
}

#[test]
fn large_tcp_frame_search_drains_low_memory_batches() -> TestResult {
    use l2_workbench::job::MemoryBudget;
    let memory = MemoryBudget::new(512 * 1024 * 1024);
    for (kind, bytes, drain) in [
        ("tcp_byte_run", 48 * 1024, true),
        ("tcp_byte_run", 1024, false),
        ("opaque", 48 * 1024, false),
    ] {
        let mut batch = [batch_case_with_kind(&memory, bytes, kind)?];
        assert_eq!(
            super::super::processing::batch_ready(&mut batch, 4, Some(&memory))?,
            drain,
            "{kind} with {bytes} bytes"
        );
    }
    Ok(())
}

fn batch_case_with_kind(
    memory: &l2_workbench::job::MemoryBudget,
    payload_bytes: usize,
    kind: &str,
) -> Result<crate::export::processing::PendingCase, Box<dyn Error>> {
    use crate::{
        export::processing::PendingCase,
        workbench::full_source::{
            FlowAnalysis, FullSourceItem, PerFlowCoverage, ReconstructionCaseOmissions,
        },
    };
    use l2_workbench::{evidence::Case, investigation::BuildResult};

    let mut case = Case::with_memory_budget(memory)?;
    if payload_bytes != 0 {
        case.add_bytes_node(
            kind,
            &vec![1; payload_bytes],
            Vec::new(),
            serde_json::json!({}),
        )?;
    }
    PendingCase::new(FullSourceItem::Flow(Box::new(FlowAnalysis {
        flow: crate::export::provenance_tests::flow(1),
        result: BuildResult {
            case,
            complete: true,
        },
        coverage: PerFlowCoverage {
            selected_records: 0,
            retained_records: 0,
            omitted_records: 0,
            retention_limits: Vec::new(),
            reconstruction_omissions: ReconstructionCaseOmissions::default(),
            complete: true,
        },
    })))
}

#[test]
fn concurrent_case_forecasts_flush_a_batch_before_exhausting_headroom() -> TestResult {
    use l2_workbench::job::MemoryBudget;
    let memory = MemoryBudget::new(512 * 1024 * 1024);
    // Each startup can reserve two 16 MiB reports before building more evidence
    let mut batch = Vec::new();
    for count in 1..=4 {
        batch.push(batch_case(&memory, 0)?);
        assert_eq!(
            super::super::processing::batch_ready(&mut batch, 20, Some(&memory))?,
            count == 4
        );
    }
    Ok(())
}

#[test]
fn batch_size_tracks_live_headroom() -> TestResult {
    use l2_workbench::job::{MemoryBudget, MemoryClass};
    let mib = 1024 * 1024;
    let memory = MemoryBudget::new(512 * mib);
    let mut batch = [batch_case(&memory, 0)?];
    // Index and cache leases can outlive many batches
    let retained = memory.try_reserve(MemoryClass::Base, 400 * mib)?;
    assert!(super::super::processing::batch_ready(
        &mut batch,
        8,
        Some(&memory)
    )?);
    drop(retained);
    assert!(!super::super::processing::batch_ready(
        &mut batch,
        8,
        Some(&memory)
    )?);
    Ok(())
}

#[test]
fn pending_case_growth_threshold() -> TestResult {
    use l2_workbench::job::{MemoryBudget, MemoryClass};

    let memory = MemoryBudget::new(512 * 1024 * 1024);
    let retained = memory.try_reserve(MemoryClass::Case, 95 * 1024 * 1024)?;
    let mut batch = [batch_case(&memory, 0)?];
    assert!(!super::super::processing::batch_ready(
        &mut batch,
        20,
        Some(&memory)
    )?);
    let boundary = memory.try_reserve(MemoryClass::Case, 1024 * 1024)?;

    assert!(
        super::super::processing::batch_ready(&mut batch, 20, Some(&memory))?,
        "queued Case charges and recovery growth should trigger collection"
    );
    drop(boundary);
    drop(retained);
    Ok(())
}

#[test]
fn largest_pending_case_growth() -> TestResult {
    use l2_workbench::job::{MemoryBudget, MemoryClass};

    let memory = MemoryBudget::new(512 * 1024 * 1024);
    let retained = memory.try_reserve(MemoryClass::Case, 87 * 1024 * 1024)?;
    let mut batch = [
        batch_case(&memory, 0)?,
        batch_case(&memory, 4 * 1024 * 1024)?,
    ];
    assert!(!super::super::processing::batch_ready(
        &mut batch,
        20,
        Some(&memory)
    )?);
    let boundary = memory.try_reserve(MemoryClass::Case, 1024 * 1024)?;
    assert!(
        super::super::processing::batch_ready(&mut batch, 20, Some(&memory))?,
        "the largest Case must supply the recovery growth forecast"
    );
    batch.swap(0, 1);
    assert!(
        super::super::processing::batch_ready(&mut batch, 20, Some(&memory))?,
        "the growth forecast must not depend on Case order"
    );
    drop(boundary);
    drop(retained);
    Ok(())
}
