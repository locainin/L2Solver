use super::*;
use crate::{
    artifact::ArtifactValidationFormat,
    derivation::{CounterByteOrder, CounterWidth, SeedCounterOrder, preview_sha256_counter_xor},
    protocol::{Direction, MessageContext, RelationalParserScope},
};
use std::error::Error;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn anchored_sessions_fixture() -> TestResult<(Vec<Vec<u8>>, RelationalTransformPlan)> {
    // Two discovery sessions + two held-out sessions with declared seed length and anchored marker
    let plaintext = b"REPEATED_HEADER_PREFIX_0123456789ABCDEF";
    let seeds: [[u8; 4]; 4] = [
        [0x11, 0x22, 0x33, 0x44],
        [0x55, 0x66, 0x77, 0x88],
        [0x99, 0xaa, 0xbb, 0xcc],
        [0xdd, 0xee, 0xff, 0x10],
    ];
    let mut messages = Vec::new();
    for seed in seeds {
        let cipher = preview_sha256_counter_xor(
            plaintext,
            &seed,
            1,
            CounterWidth::OneByte,
            CounterByteOrder::BigEndian,
            SeedCounterOrder::CounterThenSeed,
        )
        .map_err(|_| "preview transform failed")?;
        let mut msg = vec![0xaa, 0x04];
        msg.extend_from_slice(&seed);
        msg.extend_from_slice(&[0xfe, 0xed]);
        msg.extend_from_slice(&cipher);
        messages.push(msg);
    }
    let plan = RelationalTransformPlan {
        limits: RelationalTransformLimits {
            max_marker_bytes: 2,
            max_marker_offset: 4,
            max_seed_bytes: 4,
            max_locator_offset: 4,
            max_locator_candidates: 64,
            ..RelationalTransformLimits::default()
        },
        parser_scope: RelationalParserScope::AcrossSessions,
        parser_formats: vec![ArtifactValidationFormat::Png],
        counter_widths: vec![CounterWidth::OneByte, CounterWidth::TwoBytes],
        counter_byte_orders: vec![CounterByteOrder::BigEndian, CounterByteOrder::LittleEndian],
        seed_orders: vec![
            SeedCounterOrder::SeedThenCounter,
            SeedCounterOrder::CounterThenSeed,
        ],
        initial_counters: vec![0, 1],
        counter_resets: vec![RelationalCounterReset::Continuous],
    };
    Ok((messages, plan))
}

fn build_samples(messages: &[Vec<u8>]) -> Vec<RelationalRecordSample<'_>> {
    messages
        .iter()
        .enumerate()
        .map(|(index, bytes)| RelationalRecordSample {
            sample: (index + 1) as u64,
            context: MessageContext {
                source: "src".to_owned(),
                scope: "scope".to_owned(),
                session: (index + 1) as u64,
                direction: Direction::FirstToSecond,
            },
            session_order: (index + 1) as u64,
            bytes: bytes.as_slice(),
        })
        .collect()
}

#[test]
fn anchor_sub_limit_restores_full_limits_and_continues_search() -> TestResult {
    let (messages, mut plan) = anchored_sessions_fixture()?;
    // Force a small candidate cap where the 1/3 anchor allowance is strictly smaller than max_candidates
    plan.limits.max_candidates = 9;
    let samples = build_samples(&messages);

    let report = infer_relational_transform_candidates(&samples, &plan)?;
    // Must not abort early at anchor_candidate_limit (~5) and claim exhaustive
    assert_eq!(report.candidates_examined, plan.limits.max_candidates);
    assert!(!report.search_exhaustive_within_plan);
    assert!(
        report
            .search_limits
            .contains(&RelationalSearchLimit::CandidateCount)
    );

    // Resumable session must match direct search behavior
    let mut session = RelationalSearchSession::new(
        &samples,
        &plan,
        None,
        RelationalTransformEvaluationOptions::default(),
        None,
    )?;
    let mut cursor = None;
    let final_report = loop {
        match session.step(cursor, 2, |_, _, _, _| {
            Ok::<_, Infallible>(RelationalCandidateEvaluation {
                priority: 1,
                work_bytes: 0,
                assessment: (),
            })
        })? {
            RelationalSearchStep::Paused(next) => cursor = Some(next),
            RelationalSearchStep::Complete(done) => break done.report,
        }
    };
    assert_eq!(final_report.candidates_examined, plan.limits.max_candidates);
    assert!(!final_report.search_exhaustive_within_plan);
    assert!(
        final_report
            .search_limits
            .contains(&RelationalSearchLimit::CandidateCount)
    );
    Ok(())
}

#[test]
fn early_stop_in_initial_window_records_incomplete_seed_locators() -> TestResult {
    let (messages, mut plan) = anchored_sessions_fixture()?;
    // Restrict seed locators so seed_locators_complete is false, and stop in initial window
    plan.limits.max_locator_candidates = 2;
    plan.limits.max_candidates = 1;
    let samples = build_samples(&messages);

    let report = infer_relational_transform_candidates(&samples, &plan)?;
    assert!(!report.search_exhaustive_within_plan);
    assert!(
        report
            .search_limits
            .contains(&RelationalSearchLimit::CandidateCount)
    );
    assert!(
        report
            .search_limits
            .contains(&RelationalSearchLimit::LocatorCount),
        "expected LocatorCount limit when seed locators were truncated before early stop"
    );
    Ok(())
}

#[test]
fn anchor_prefix_probe_stops_scanning_after_work_limited() -> TestResult {
    let (messages, mut plan) = anchored_sessions_fixture()?;
    // Pick a tight work limit so probe_allowance becomes a tiny positive remainder < 1 prefix probe
    let samples = build_samples(&messages);
    let replay_reserve = maximum_full_candidate_work(&samples, plan.limits, &plan.counter_widths)?;
    plan.limits.max_work_bytes = replay_reserve.saturating_mul(3).saturating_add(16);
    plan.limits.max_candidates = 64;

    let report = infer_relational_transform_candidates(&samples, &plan)?;
    assert!(!report.prefix_probe_complete);
    // Should stop on the very first WorkLimited hypothesis instead of scanning all remaining hypotheses
    assert!(
        report.prefix_probe_hypotheses_examined <= 2,
        "expected prefix probing to stop promptly on WorkLimited, saw {} hypotheses",
        report.prefix_probe_hypotheses_examined
    );
    Ok(())
}
