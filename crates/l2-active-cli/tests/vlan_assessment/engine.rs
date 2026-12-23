use std::{
    collections::VecDeque,
    error::Error,
    io,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use l2_active::{ArpReport, Limits, PreSendUsage, ReceiveEvent};

use super::{
    arp_fixture,
    engine::{self, Assessment, Attempt, FailureStage, Phase, SkipReason, Step},
    report_fixture::report,
};

fn next_report(reports: &mut VecDeque<ArpReport>) -> Attempt {
    reports.pop_front().map_or_else(
        || Attempt::Failure {
            stage: FailureStage::Open,
            error: io::Error::other("unexpected extra attempt"),
            close_error: None,
        },
        |report| Attempt::Report {
            report,
            close_error: None,
        },
    )
}

fn run_single_report(report: ArpReport) -> Result<(usize, Assessment), Box<dyn Error>> {
    let budget = Limits::new(Duration::from_secs(1), 10, 1_000)?;
    let mut reports = VecDeque::from([report]);
    let mut calls = 0;
    let result = engine::run(
        budget,
        Instant::now() + Duration::from_secs(1),
        &AtomicBool::new(false),
        |_, _, _| {
            calls += 1;
            next_report(&mut reports)
        },
    );
    Ok((calls, result))
}

#[test]
fn runs_control_test_control_with_separate_budgets_and_one_deadline() -> Result<(), Box<dyn Error>>
{
    let budget = Limits::new(Duration::from_secs(3), 10, 1_000)?;
    let mut reports = VecDeque::from([
        report(&[arp_fixture::REMOTE_MAC], Some(PreSendUsage::new(2, 100)))?,
        report(&[], Some(PreSendUsage::new(0, 0)))?,
        report(&[arp_fixture::REMOTE_MAC], Some(PreSendUsage::new(0, 0)))?,
    ]);
    let mut calls = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    let result = engine::run(
        budget,
        deadline,
        &AtomicBool::new(false),
        |phase, limits, end| {
            calls.push((phase, limits, end));
            next_report(&mut reports)
        },
    );
    let phases: Vec<_> = calls.iter().map(|(phase, _, _)| *phase).collect();
    assert_eq!(
        phases,
        [Phase::ControlBefore, Phase::Test, Phase::ControlAfter]
    );
    let first = calls.first().ok_or("missing first call")?;
    let test = calls.get(1).ok_or("missing test call")?;
    let last = calls.get(2).ok_or("missing final call")?;
    assert_eq!(
        (first.1.max_received_packets(), first.1.max_received_bytes()),
        (10, 1_000)
    );
    assert_eq!(
        (test.1.max_received_packets(), test.1.max_received_bytes()),
        (10, 1_000)
    );
    assert_eq!(
        (last.1.max_received_packets(), last.1.max_received_bytes()),
        (7, 840)
    );
    assert!(calls.iter().all(|(_, _, end)| *end <= deadline));
    let Step::Attempted { limits, .. } = &result.before else {
        return Err("missing first attempt limits".into());
    };
    assert_eq!(*limits, first.1);
    assert!(matches!(result.test, Step::Attempted { .. }));
    assert!(matches!(result.after, Step::Attempted { .. }));
    Ok(())
}

#[test]
fn unknown_control_accounting_still_allows_the_separately_bounded_test_but_not_control_after()
-> Result<(), Box<dyn Error>> {
    let budget = Limits::new(Duration::from_secs(1), 10, 1_000)?;
    let mut reports = VecDeque::from([
        report(&[arp_fixture::REMOTE_MAC], None)?,
        report(&[], Some(PreSendUsage::new(0, 0)))?,
    ]);
    let mut phases = Vec::new();
    let result = engine::run(
        budget,
        Instant::now() + Duration::from_secs(1),
        &AtomicBool::new(false),
        |phase, _, _| {
            phases.push(phase);
            next_report(&mut reports)
        },
    );
    assert_eq!(phases, [Phase::ControlBefore, Phase::Test]);
    assert!(matches!(result.after, Step::Skipped(SkipReason::Budget)));
    Ok(())
}

#[test]
fn cancellation_after_control_prevents_both_later_transmissions() -> Result<(), Box<dyn Error>> {
    let budget = Limits::new(Duration::from_secs(1), 10, 1_000)?;
    let cancelled = AtomicBool::new(false);
    let mut reports = VecDeque::from([report(
        &[arp_fixture::REMOTE_MAC],
        Some(PreSendUsage::new(0, 0)),
    )?]);
    let mut calls = 0;
    let result = engine::run(
        budget,
        Instant::now() + Duration::from_secs(1),
        &cancelled,
        |_, _, _| {
            calls += 1;
            cancelled.store(true, Ordering::Release);
            next_report(&mut reports)
        },
    );
    assert_eq!(calls, 1);
    assert!(matches!(result.test, Step::Skipped(SkipReason::Cancelled)));
    assert!(matches!(result.after, Step::Skipped(SkipReason::Cancelled)));
    Ok(())
}

#[test]
fn helper_open_failure_stops_remaining_phases() -> Result<(), Box<dyn Error>> {
    let budget = Limits::new(Duration::from_secs(1), 10, 1_000)?;
    let mut calls = 0;
    let result = engine::run(
        budget,
        Instant::now() + Duration::from_secs(1),
        &AtomicBool::new(false),
        |_, _, _| {
            calls += 1;
            Attempt::Failure {
                stage: FailureStage::Open,
                error: io::Error::from(io::ErrorKind::PermissionDenied),
                close_error: None,
            }
        },
    );
    assert_eq!(calls, 1);
    assert!(matches!(
        result.test,
        Step::Skipped(SkipReason::PreviousFailure)
    ));
    assert!(matches!(
        result.after,
        Step::Skipped(SkipReason::PreviousFailure)
    ));
    Ok(())
}

#[test]
fn send_timeout_before_acceptance_stops_the_remaining_phases() -> Result<(), Box<dyn Error>> {
    let mut link = arp_fixture::Link::new(Vec::new(), Some(0))?;
    link.timeout_during_send = true;
    let report = arp_fixture::probe(Some(arp_fixture::REMOTE_MAC), 10, 1_000)?
        .run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(
        report.summary().stop_reason(),
        l2_active::StopReason::Deadline
    );
    assert_eq!(report.summary().sent_packets(), 0);
    let (calls, result) = run_single_report(report)?;
    assert_eq!(calls, 1);
    assert!(matches!(
        result.test,
        Step::Skipped(SkipReason::PreviousFailure)
    ));
    assert!(matches!(
        result.after,
        Step::Skipped(SkipReason::PreviousFailure)
    ));
    Ok(())
}

#[test]
fn silent_control_with_an_accepted_send_does_not_stop_the_other_phases()
-> Result<(), Box<dyn Error>> {
    let budget = Limits::new(Duration::from_secs(1), 10, 1_000)?;
    let mut reports = VecDeque::from([
        report(&[], Some(PreSendUsage::new(0, 0)))?,
        report(&[], Some(PreSendUsage::new(0, 0)))?,
        report(&[], Some(PreSendUsage::new(0, 0)))?,
    ]);
    let mut calls = 0;
    let result = engine::run(
        budget,
        Instant::now() + Duration::from_secs(1),
        &AtomicBool::new(false),
        |_, _, _| {
            calls += 1;
            next_report(&mut reports)
        },
    );
    assert_eq!(calls, 3);
    assert!(matches!(result.after, Step::Attempted { .. }));
    Ok(())
}

#[test]
fn final_scope_sample_failure_stops_the_other_phases() -> Result<(), Box<dyn Error>> {
    let mut link = arp_fixture::Link::new(vec![ReceiveEvent::TimedOut], Some(0))?;
    link.backlog_error = Some(io::ErrorKind::InvalidData);
    let report = arp_fixture::probe(Some(arp_fixture::REMOTE_MAC), 10, 1_000)?
        .run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.summary().sent_packets(), 1);
    assert_eq!(
        report.summary().stop_reason(),
        l2_active::StopReason::Deadline
    );
    assert!(report.summary().backlog_error().is_some());
    let (calls, result) = run_single_report(report)?;
    assert_eq!(calls, 1);
    assert!(matches!(
        result.test,
        Step::Skipped(SkipReason::PreviousFailure)
    ));
    assert!(matches!(
        result.after,
        Step::Skipped(SkipReason::PreviousFailure)
    ));
    Ok(())
}

#[test]
fn preparation_and_run_failures_keep_their_error_and_cleanup_details() -> Result<(), Box<dyn Error>>
{
    let budget = Limits::new(Duration::from_secs(1), 10, 1_000)?;
    for expected in [FailureStage::Prepare, FailureStage::Run] {
        let result = engine::run(
            budget,
            Instant::now() + Duration::from_secs(1),
            &AtomicBool::new(false),
            |_, _, _| Attempt::Failure {
                stage: expected,
                error: io::Error::from(io::ErrorKind::PermissionDenied),
                close_error: Some(io::Error::other("cleanup was not confirmed")),
            },
        );
        let Step::Attempted {
            outcome:
                Attempt::Failure {
                    stage,
                    error,
                    close_error,
                },
            ..
        } = result.before
        else {
            return Err("failed attempt was not retained".into());
        };
        assert_eq!(stage, expected);
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(close_error.is_some());
        assert!(matches!(
            result.test,
            Step::Skipped(SkipReason::PreviousFailure)
        ));
    }
    Ok(())
}

#[test]
fn close_error_and_fatal_stop_reasons_stop_remaining_phases() -> Result<(), Box<dyn Error>> {
    let budget = Limits::new(Duration::from_secs(1), 10, 1_000)?;
    let ok_report = report(&[arp_fixture::REMOTE_MAC], Some(PreSendUsage::new(0, 0)))?;
    let mut reports = VecDeque::from([ok_report]);
    let mut calls = 0;
    let with_close_error = engine::run(
        budget,
        Instant::now() + Duration::from_secs(1),
        &AtomicBool::new(false),
        |_, _, _| {
            calls += 1;
            reports.pop_front().map_or_else(
                || Attempt::Failure {
                    stage: FailureStage::Open,
                    error: io::Error::other("unexpected extra attempt"),
                    close_error: None,
                },
                |report| Attempt::Report {
                    report,
                    close_error: Some(io::Error::other("close failed")),
                },
            )
        },
    );
    assert_eq!(calls, 1);
    assert!(matches!(
        with_close_error.test,
        Step::Skipped(SkipReason::PreviousFailure)
    ));
    assert!(matches!(
        with_close_error.after,
        Step::Skipped(SkipReason::PreviousFailure)
    ));

    // InterfaceDown and BackendDeadline stop subsequent phases even after send acceptance
    for event in [ReceiveEvent::InterfaceDown, ReceiveEvent::BackendTimedOut] {
        let mut link = arp_fixture::Link::new(vec![event], Some(0))?;
        let phase_report = arp_fixture::probe(Some(arp_fixture::REMOTE_MAC), 10, 1_000)?
            .run(&mut link, &AtomicBool::new(false))?;
        let (phase_calls, result) = run_single_report(phase_report)?;
        assert_eq!(phase_calls, 1);
        assert!(matches!(
            result.test,
            Step::Skipped(SkipReason::PreviousFailure)
        ));
        assert!(matches!(
            result.after,
            Step::Skipped(SkipReason::PreviousFailure)
        ));
    }
    Ok(())
}

#[test]
fn pre_cancelled_or_expired_engine_skips_all_phases_without_executing() -> Result<(), Box<dyn Error>>
{
    let budget = Limits::new(Duration::from_secs(1), 10, 1_000)?;
    let mut calls = 0;
    let cancelled_result = engine::run(
        budget,
        Instant::now() + Duration::from_secs(1),
        &AtomicBool::new(true),
        |_, _, _| {
            calls += 1;
            Attempt::Failure {
                stage: FailureStage::Prepare,
                error: io::Error::other("should not run"),
                close_error: None,
            }
        },
    );
    assert_eq!(calls, 0);
    assert!(matches!(
        cancelled_result.before,
        Step::Skipped(SkipReason::Cancelled)
    ));
    assert!(matches!(
        cancelled_result.test,
        Step::Skipped(SkipReason::Cancelled)
    ));
    assert!(matches!(
        cancelled_result.after,
        Step::Skipped(SkipReason::Cancelled)
    ));

    let expired_result = engine::run(
        budget,
        Instant::now(),
        &AtomicBool::new(false),
        |_, _, _| {
            calls += 1;
            Attempt::Failure {
                stage: FailureStage::Prepare,
                error: io::Error::other("should not run"),
                close_error: None,
            }
        },
    );
    assert_eq!(calls, 0);
    assert!(matches!(
        expired_result.before,
        Step::Skipped(SkipReason::Deadline)
    ));
    assert!(matches!(
        expired_result.test,
        Step::Skipped(SkipReason::Deadline)
    ));
    assert!(matches!(
        expired_result.after,
        Step::Skipped(SkipReason::Deadline)
    ));
    Ok(())
}
