use l2_workbench::protocol::{
    self, BoundaryAliasGroup, BoundaryCandidate, BoundaryStatus, ByteRange, ByteRunSample,
    Direction, FramingBootstrapReport, FramingBootstrapRunReport, FramingKind,
    FramingValidationBasis, HoldoutBasis, LengthMeaning, ProtocolError, ProtocolLimits,
};

use crate::support::{TestResult, protocol as proto};
const fn lp(offset: usize, width: usize, meaning: LengthMeaning) -> FramingKind {
    proto::lp(offset, width, protocol::ByteOrder::BigEndian, meaning)
}

fn run(sample: u64, session: u64, bytes: &'static [u8]) -> ByteRunSample<'static> {
    run_direction(sample, session, Direction::FirstToSecond, bytes)
}

fn run_direction(
    sample: u64,
    session: u64,
    direction: Direction,
    bytes: &'static [u8],
) -> ByteRunSample<'static> {
    ByteRunSample {
        sample,
        context: Some(proto::message_context(
            "synthetic",
            "capture",
            session,
            direction,
        )),
        bytes,
    }
}

const fn unscoped_run(sample: u64, bytes: &'static [u8]) -> ByteRunSample<'static> {
    ByteRunSample {
        sample,
        context: None,
        bytes,
    }
}

fn scoped_runs(payloads: &[&'static [u8]]) -> Vec<ByteRunSample<'static>> {
    payloads
        .iter()
        .enumerate()
        .map(|(idx, bytes)| {
            let id = (idx + 1) as u64;
            run(id, id, bytes)
        })
        .collect()
}

fn find_candidate<'a>(
    run_report: &'a FramingBootstrapRunReport,
    kind: &FramingKind,
) -> TestResult<&'a BoundaryCandidate> {
    run_report
        .boundaries
        .candidates
        .iter()
        .find(|c| c.kind == *kind)
        .ok_or_else(|| format!("missing candidate {kind:?}").into())
}

fn all_runs(report: &FramingBootstrapReport) -> impl Iterator<Item = &FramingBootstrapRunReport> {
    report.discovery.iter().chain(&report.holdout)
}

#[test]
fn length_prefix_and_delimiter_candidates_bootstrap() -> TestResult {
    let lp_runs = scoped_runs(&[
        b"\x04one\x04two",
        b"\x04red\x04fox",
        b"\x04sun\x04day",
        b"\x04hot\x04tea",
    ]);
    let lp_report = protocol::bootstrap_framing_with_limits(&lp_runs, ProtocolLimits::default())?;
    let lp_kind = lp(0, 1, LengthMeaning::WholeMessage);
    assert!(lp_report.hypotheses.contains(&lp_kind));
    assert_eq!(lp_report.discovery_samples, [1, 2]);
    assert_eq!(lp_report.holdout_samples, [3, 4]);
    assert_eq!(
        lp_report.validation_basis,
        FramingValidationBasis::HeldOutRuns
    );
    assert_eq!((lp_report.discovery.len(), lp_report.holdout.len()), (2, 2));
    for rr in all_runs(&lp_report) {
        let cand = find_candidate(rr, &lp_kind)?;
        assert_eq!(
            (cand.status, cand.frame_count),
            (BoundaryStatus::Complete, 2)
        );
    }

    let dl_runs = scoped_runs(&[b"one\ntwo\n", b"red\nfox\n", b"sun\nday\n", b"hot\ntea\n"]);
    let dl_report = protocol::bootstrap_framing_with_limits(&dl_runs, ProtocolLimits::default())?;
    let dl_kind = FramingKind::Delimiter { byte: b'\n' };
    assert!(dl_report.hypotheses.contains(&dl_kind));
    for rr in all_runs(&dl_report) {
        let cand = find_candidate(rr, &dl_kind)?;
        assert_eq!(
            (cand.status, cand.frame_count),
            (BoundaryStatus::Complete, 2)
        );
    }
    Ok(())
}

#[test]
fn aliases_truncated_tails_and_holdout_contradictions_survive() -> TestResult {
    // 1. Aliased length-prefix interpretations survive together
    let alias_runs = scoped_runs(&[
        b"\0\x04ab\0\x04cd",
        b"\0\x04ef\0\x04gh",
        b"\0\x04ij\0\x04kl",
        b"\0\x04mn\0\x04op",
    ]);
    let alias_rep =
        protocol::bootstrap_framing_with_limits(&alias_runs, ProtocolLimits::default())?;
    let disc = alias_rep.discovery.first().ok_or("missing discovery run")?;
    let wide = lp(0, 2, LengthMeaning::WholeMessage);
    let narrow = lp(1, 1, LengthMeaning::WholeMessage);
    assert!(disc.boundaries.aliases.iter().any(|group| {
        let kinds: Vec<_> = group
            .candidate_indices
            .iter()
            .filter_map(|&i| disc.boundaries.candidates.get(i))
            .map(|c| &c.kind)
            .collect();
        group.candidate_indices.len() >= 2 && kinds.contains(&&wide) && kinds.contains(&&narrow)
    }));

    // 2. Truncated tails & 3. Holdout contradictions
    let kind = lp(0, 1, LengthMeaning::WholeMessage);
    let trunc_runs = scoped_runs(&[
        b"\x04one\x04two",
        b"\x04red\x04fox",
        b"\x04sun\x04da",
        b"\x04hot\x04te",
    ]);
    let trunc_rep =
        protocol::bootstrap_framing_with_limits(&trunc_runs, ProtocolLimits::default())?;
    assert_ne!(trunc_rep.holdout.len(), 0);
    for rr in &trunc_rep.holdout {
        let cand = find_candidate(rr, &kind)?;
        assert_eq!(cand.status, BoundaryStatus::IncompleteTail);
        assert_eq!(cand.trailing, Some(ByteRange { start: 4, end: 7 }));
    }

    let bad_runs = scoped_runs(&[b"\x04one\x04two", b"\x04red\x04fox", b"\0xyz", b"\0abc"]);
    let bad_rep = protocol::bootstrap_framing_with_limits(&bad_runs, ProtocolLimits::default())?;
    assert!(
        !bad_rep.discovery_samples.is_empty() && bad_rep.discovery_samples.iter().all(|&s| s <= 2)
    );
    assert!(!bad_rep.holdout_samples.is_empty() && bad_rep.holdout_samples.iter().all(|&s| s >= 3));
    assert_ne!(bad_rep.holdout.len(), 0);
    for rr in &bad_rep.holdout {
        let cand = find_candidate(rr, &kind)?;
        assert_eq!(cand.status, BoundaryStatus::InvalidCandidate);
        assert_eq!(cand.issue_offset, Some(0));
        assert_eq!(cand.trailing, Some(ByteRange { start: 0, end: 4 }));
    }
    Ok(())
}

#[test]
fn candidate_and_detail_omissions_are_reported() -> TestResult {
    let runs = scoped_runs(&[b"one\ntwo\n", b"red\nfox\n", b"sun\nday\n", b"hot\ntea\n"]);
    let cand_rep = protocol::bootstrap_framing_with_limits(
        &runs,
        ProtocolLimits {
            max_candidates: 1,
            ..ProtocolLimits::default()
        },
    )?;
    assert_eq!(cand_rep.hypotheses.len(), 1);
    assert!(cand_rep.omitted_candidates > 0);
    assert!(!cand_rep.search_exhaustive_within_plan && cand_rep.report_details_complete);
    assert!(
        !cand_rep.discovery.is_empty()
            && cand_rep
                .discovery
                .iter()
                .all(|r| r.candidate_generation_omissions.is_some_and(|n| n > 0))
    );
    assert!(
        !cand_rep.holdout.is_empty()
            && cand_rep
                .holdout
                .iter()
                .all(|r| r.candidate_generation_omissions.is_none())
    );

    let detail_runs = scoped_runs(&[b"a\nb\nc\n", b"d\ne\nf\n", b"g\nh\ni\n", b"j\nk\nl\n"]);
    let detail_rep = protocol::bootstrap_framing_with_limits(
        &detail_runs,
        ProtocolLimits {
            max_report_bytes: 4
                * (std::mem::size_of::<BoundaryCandidate>() + 2 * std::mem::size_of::<ByteRange>()),
            ..ProtocolLimits::default()
        },
    )?;
    assert!(detail_rep.search_exhaustive_within_plan && !detail_rep.report_details_complete);
    assert!(detail_rep.omitted_candidate_details > 0);
    Ok(())
}

#[test]
fn execution_plan_retains_hypotheses_and_omission_flags() -> TestResult {
    let runs = scoped_runs(&[b"one\ntwo\n", b"red\nfox\n", b"sun\nday\n", b"hot\ntea\n"]);
    let tiny = ProtocolLimits {
        max_report_bytes: 1,
        ..ProtocolLimits::default()
    };
    let first = protocol::bootstrap_framing_with_execution_plan(&runs, tiny)?;
    let second = protocol::bootstrap_framing_with_execution_plan(&runs, tiny)?;
    assert_eq!(first.report.hypotheses.len(), 0);
    assert_eq!(
        first.report.omitted_hypothesis_details,
        first.execution_plan.hypotheses.len()
    );
    assert!(first.report.search_exhaustive_within_plan && !first.report.report_details_complete);
    assert_ne!(first.execution_plan.hypotheses.len(), 0);
    assert_eq!(
        first.execution_plan.hypotheses,
        second.execution_plan.hypotheses
    );
    assert_eq!(
        first.execution_plan.surviving_hypotheses,
        second.execution_plan.surviving_hypotheses
    );
    assert!(all_runs(&first.report).all(|r| {
        r.boundaries.evaluated_candidates == first.execution_plan.hypotheses.len()
            && r.boundaries.candidates.is_empty()
    }));

    let bounded = protocol::bootstrap_framing_with_execution_plan(
        &runs,
        ProtocolLimits {
            max_candidates: 1,
            max_report_bytes: 1,
            ..ProtocolLimits::default()
        },
    )?;
    assert_eq!(bounded.execution_plan.hypotheses.len(), 1);
    assert!(bounded.report.omitted_candidates > 0 && !bounded.report.search_exhaustive_within_plan);
    assert_eq!(
        (
            bounded.report.hypotheses.len(),
            bounded.report.omitted_hypothesis_details
        ),
        (0, 1)
    );
    assert_eq!(
        bounded.execution_plan.surviving_hypotheses,
        [FramingKind::Delimiter { byte: b'\n' }]
    );
    Ok(())
}

#[test]
fn execution_plan_survivors_require_complete_boundaries_on_every_run() -> TestResult {
    let runs = scoped_runs(&[
        b"\x08a\na\nb\nc\n",
        b"\x08a\na\nb\nc\n",
        b"\0a\na\nb\nc\n",
        b"\0a\na\nb\nc\n",
    ]);
    let output = protocol::bootstrap_framing_with_execution_plan(
        &runs,
        ProtocolLimits {
            max_report_bytes: 1,
            ..ProtocolLimits::default()
        },
    )?;
    let surviving = [
        FramingKind::Delimiter { byte: b'\n' },
        FramingKind::FixedSize { bytes: 3 },
    ];
    let rejected = [
        FramingKind::Delimiter { byte: b'a' },
        lp(0, 1, LengthMeaning::BytesAfterField),
        lp(0, 1, LengthMeaning::WholeMessage),
    ];

    assert!(all_runs(&output.report).all(|r| r.boundaries.candidates.is_empty()));
    for h in surviving.iter().chain(&rejected) {
        assert!(output.execution_plan.hypotheses.contains(h));
    }
    for h in &surviving {
        assert!(output.execution_plan.surviving_hypotheses.contains(h));
    }
    for h in &rejected {
        assert!(!output.execution_plan.surviving_hypotheses.contains(h));
    }
    Ok(())
}

#[test]
fn many_short_runs_bound_materialized_candidate_records() -> TestResult {
    let mut runs = Vec::new();
    runs.try_reserve_exact(4_096)
        .map_err(|_| "could not reserve scale-test runs")?;
    for sample in 1..=4_096 {
        runs.push(unscoped_run(sample, b"x"));
    }
    let limits = ProtocolLimits::default();
    let report = protocol::bootstrap_framing_with_limits(&runs, limits)?;

    let evaluated: usize = all_runs(&report)
        .map(|r| r.boundaries.evaluated_candidates)
        .sum();
    let retained: usize = all_runs(&report)
        .map(|r| r.boundaries.candidates.len())
        .sum();
    assert!(all_runs(&report).all(|r| {
        r.boundaries.aliases.iter().all(|g| {
            g.candidate_indices
                .iter()
                .all(|&i| i < r.boundaries.candidates.len())
        })
    }));
    let retained_bytes = report.hypotheses.len() * std::mem::size_of::<FramingKind>()
        + all_runs(&report)
            .map(|r| &r.boundaries)
            .map(|b| {
                b.candidates.len() * std::mem::size_of::<BoundaryCandidate>()
                    + b.candidates
                        .iter()
                        .map(|c| c.frames.len() * std::mem::size_of::<ByteRange>())
                        .sum::<usize>()
                    + b.aliases.len() * std::mem::size_of::<BoundaryAliasGroup>()
                    + b.aliases
                        .iter()
                        .map(|g| g.candidate_indices.len() * std::mem::size_of::<usize>())
                        .sum::<usize>()
            })
            .sum::<usize>();

    assert_eq!(report.hypotheses.len(), 224);
    assert_eq!(evaluated, report.hypotheses.len() * runs.len());
    assert!(evaluated > 900_000 && evaluated > retained && retained < evaluated / 2);
    assert_eq!(report.omitted_candidate_details, evaluated - retained);
    assert!(!report.report_details_complete && report.search_exhaustive_within_plan);
    assert!(retained_bytes <= limits.max_report_bytes);
    Ok(())
}

#[test]
fn holdout_split_policies_and_insufficient_run_errors() -> TestResult {
    // Complete sessions stay together
    let sess_runs = [
        run(1, 1, b"one\ntwo\n"),
        run(2, 1, b"red\nfox\n"),
        run(3, 2, b"sun\nday\n"),
        run(4, 2, b"hot\ntea\n"),
        run(5, 3, b"old\nnew\n"),
        run(6, 4, b"ice\nbox\n"),
    ];
    let rep = protocol::bootstrap_framing_with_limits(&sess_runs, ProtocolLimits::default())?;
    assert_eq!(rep.split_basis, HoldoutBasis::CompleteSessions);
    assert_eq!(
        (
            rep.discovery_samples.as_slice(),
            rep.holdout_samples.as_slice()
        ),
        ([1, 2, 3, 4].as_slice(), [5, 6].as_slice())
    );

    // Unscoped runs split by sample order
    let unscoped = [
        unscoped_run(1, b"one\ntwo\n"),
        unscoped_run(2, b"red\nfox\n"),
        unscoped_run(3, b"sun\nday\n"),
        unscoped_run(4, b"hot\ntea\n"),
    ];
    let rep = protocol::bootstrap_framing_with_limits(&unscoped, ProtocolLimits::default())?;
    assert_eq!(rep.split_basis, HoldoutBasis::SampleOrder);
    assert_eq!(
        (
            rep.discovery_samples.as_slice(),
            rep.holdout_samples.as_slice()
        ),
        ([1, 2].as_slice(), [3, 4].as_slice())
    );

    // Single run reports DiscoveryOnly with holdout limitation
    let single = protocol::bootstrap_framing_with_limits(
        &[unscoped_run(1, b"one\ntwo\n")],
        ProtocolLimits::default(),
    )?;
    assert_eq!(
        single.validation_basis,
        FramingValidationBasis::DiscoveryOnly
    );
    assert_eq!(
        (
            single.discovery_samples.as_slice(),
            single.holdout_samples.len()
        ),
        ([1].as_slice(), 0)
    );
    assert!(
        single
            .limitations
            .iter()
            .any(|l| l.contains("independent holdout"))
    );

    // Single session with both directions stays DiscoveryOnly
    let one_sess = protocol::bootstrap_framing_with_limits(
        &[
            run_direction(1, 1, Direction::FirstToSecond, b"one\ntwo\n"),
            run_direction(2, 1, Direction::SecondToFirst, b"red\nfox\n"),
        ],
        ProtocolLimits::default(),
    )?;
    assert_eq!(
        (one_sess.validation_basis, one_sess.split_basis),
        (
            FramingValidationBasis::DiscoveryOnly,
            HoldoutBasis::CompleteSessions
        )
    );
    assert_eq!(
        (
            one_sess.discovery_samples.as_slice(),
            one_sess.holdout_samples.len()
        ),
        ([1, 2].as_slice(), 0)
    );

    // Empty runs rejected
    assert_eq!(
        protocol::bootstrap_framing_with_limits(&[], ProtocolLimits::default()),
        Err(ProtocolError::InsufficientRuns { count: 0 })
    );
    Ok(())
}
