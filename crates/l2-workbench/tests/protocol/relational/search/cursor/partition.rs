use super::{
    Job, MemoryBudget, OwnedRecord, RelationalCursorError, RelationalRestoreBudget, TestResult,
    borrow_samples,
};
use l2_workbench::protocol::{
    Direction, RelationalTransformError, RelationalTransformLimits,
    prepare_relational_session_partition,
};

fn two_records() -> Vec<OwnedRecord> {
    vec![
        (1, Direction::FirstToSecond, vec![1]),
        (2, Direction::SecondToFirst, vec![2]),
    ]
}

fn partition_memory() -> MemoryBudget {
    MemoryBudget::new(16 * 1024 * 1024)
}

#[test]
fn partition_orders_capture_ties_by_session_and_keeps_sessions_together() -> TestResult<()> {
    let records = vec![
        (9, Direction::FirstToSecond, vec![1]),
        (1, Direction::FirstToSecond, vec![2]),
        (2, Direction::FirstToSecond, vec![3]),
        (4, Direction::FirstToSecond, vec![4]),
        (7, Direction::FirstToSecond, vec![5]),
        (9, Direction::SecondToFirst, vec![6]),
    ];
    let mut samples = borrow_samples(&records)?;
    for sample in &mut samples {
        sample.session_order = match sample.context.session {
            1 | 9 => 1,
            2 => 3,
            4 => 4,
            7 => 5,
            _ => return Err("unexpected session".into()),
        };
    }
    let memory = partition_memory();
    let mut work = RelationalRestoreBudget::new(1_000_000, 0);
    let (discovery, heldout, lease) = prepare_relational_session_partition(
        &samples,
        RelationalTransformLimits::default(),
        None,
        &memory,
        &mut work,
    )?;
    assert_eq!(
        discovery.iter().map(|id| id.session).collect::<Vec<_>>(),
        [1, 9, 2]
    );
    assert_eq!(
        heldout.iter().map(|id| id.session).collect::<Vec<_>>(),
        [4, 7]
    );
    assert!(
        discovery
            .iter()
            .chain(&heldout)
            .all(|id| id.source == "synthetic-source" && id.scope == "synthetic-scope")
    );
    assert!(work.verification_work_bytes() > 0 && memory.snapshot()?.used_bytes > 0);
    drop((discovery, heldout, lease));
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn partition_rejects_invalid_source_records_and_charges_the_attempt() -> TestResult<()> {
    let records = two_records();
    let samples = borrow_samples(&records)?;
    let mut empty_source = samples.clone();
    empty_source
        .first_mut()
        .ok_or("missing source")?
        .context
        .source
        .clear();
    let mut duplicate_id = samples.clone();
    let first_id = duplicate_id.first().ok_or("missing first")?.sample;
    duplicate_id.get_mut(1).ok_or("missing second")?.sample = first_id;
    let mut conflicting_order = samples;
    let first = conflicting_order.first().ok_or("missing first")?;
    let (session, order) = (first.context.session, first.session_order + 1);
    let second = conflicting_order.get_mut(1).ok_or("missing second")?;
    second.context.session = session;
    second.session_order = order;

    for invalid in [empty_source, duplicate_id, conflicting_order] {
        let memory = partition_memory();
        let mut work = RelationalRestoreBudget::new(1_000_000, 0);
        assert!(matches!(
            prepare_relational_session_partition(
                &invalid,
                RelationalTransformLimits::default(),
                None,
                &memory,
                &mut work,
            ),
            Err(RelationalCursorError::Search(
                RelationalTransformError::InvalidInput(_)
            ))
        ));
        assert!(work.verification_work_bytes() > 0);
        assert_eq!(memory.snapshot()?.used_bytes, 0);
    }
    Ok(())
}

#[test]
fn partition_respects_work_memory_session_and_cancellation_limits() -> TestResult<()> {
    let records = two_records();
    let samples = borrow_samples(&records)?;
    let limits = RelationalTransformLimits::default();
    let memory = partition_memory();

    let mut no_work = RelationalRestoreBudget::new(0, 0);
    assert!(matches!(
        prepare_relational_session_partition(&samples, limits, None, &memory, &mut no_work),
        Err(RelationalCursorError::RestoreWorkLimit)
    ));
    assert_eq!(memory.snapshot()?.used_bytes, 0);

    let mut limited = RelationalRestoreBudget::new(1_024, 0);
    assert!(limited.try_charge_verification(23));
    assert!(matches!(
        prepare_relational_session_partition(&samples, limits, None, &memory, &mut limited),
        Err(RelationalCursorError::RestoreWorkLimit)
    ));
    assert!(limited.verification_work_bytes() > 23 && memory.snapshot()?.used_bytes == 0);

    let no_memory = MemoryBudget::new(0);
    let mut work = RelationalRestoreBudget::new(1_000_000, 0);
    assert!(matches!(
        prepare_relational_session_partition(&samples, limits, None, &no_memory, &mut work),
        Err(RelationalCursorError::Memory(_))
    ));
    assert!(work.verification_work_bytes() > 0);

    let capped = RelationalTransformLimits {
        max_sessions: 1,
        ..limits
    };
    let mut work = RelationalRestoreBudget::new(1_000_000, 0);
    assert!(matches!(
        prepare_relational_session_partition(&samples, capped, None, &memory, &mut work),
        Err(RelationalCursorError::Search(
            RelationalTransformError::TooManySessions { .. }
        ))
    ));
    assert!(work.verification_work_bytes() > 0 && memory.snapshot()?.used_bytes == 0);

    let job = Job::new("partition cancellation");
    job.request_cancel();
    let mut cancelled = RelationalRestoreBudget::new(1_000_000, 0);
    assert!(matches!(
        prepare_relational_session_partition(&samples, limits, Some(&job), &memory, &mut cancelled),
        Err(RelationalCursorError::Search(_))
    ));
    assert_eq!(
        (
            cancelled.verification_work_bytes(),
            memory.snapshot()?.used_bytes
        ),
        (0, 0)
    );
    Ok(())
}

#[test]
fn partition_charges_longer_strings_and_handles_realistic_cohorts() -> TestResult<()> {
    let records = two_records();
    let samples = borrow_samples(&records)?;
    let mut longer = samples.clone();
    for sample in &mut longer {
        sample.context.source.push_str(&"x".repeat(512));
        sample.context.scope.push_str(&"y".repeat(512));
    }
    let memory = partition_memory();
    let limits = RelationalTransformLimits::default();
    let (mut first, mut second) = (
        RelationalRestoreBudget::new(1_000_000, 0),
        RelationalRestoreBudget::new(1_000_000, 0),
    );
    let short = prepare_relational_session_partition(&samples, limits, None, &memory, &mut first)?;
    let long = prepare_relational_session_partition(&longer, limits, None, &memory, &mut second)?;
    assert!(second.verification_work_bytes() > first.verification_work_bytes());
    drop((short, long));

    let cohort = (0_u32..500)
        .map(|i| (1 + i % 20, Direction::FirstToSecond, vec![1]))
        .collect::<Vec<_>>();
    let mut work = RelationalRestoreBudget::new(32 * 1024 * 1024, 0);
    let (discovery, heldout, lease) = prepare_relational_session_partition(
        &borrow_samples(&cohort)?,
        limits,
        None,
        &memory,
        &mut work,
    )?;
    assert_eq!((discovery.len(), heldout.len()), (10, 10));
    assert!(work.verification_work_bytes() <= 32 * 1024 * 1024);
    drop((discovery, heldout, lease));
    Ok(())
}
