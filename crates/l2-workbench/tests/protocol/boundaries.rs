use l2_workbench::protocol::{
    self, BoundaryAliasGroup, BoundaryCandidate, BoundaryStatus, ByteOrder, ByteRange,
    ByteRunSample, Direction, FrameBoundary, FramingKind, LengthMeaning, MessageContext,
    ProtocolError, ProtocolLimits,
};
use std::error::Error;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const fn range(start: usize, end: usize) -> ByteRange {
    ByteRange { start, end }
}

const fn lp(offset: usize, width: usize) -> FramingKind {
    FramingKind::LengthPrefix {
        offset,
        width,
        byte_order: ByteOrder::BigEndian,
        meaning: LengthMeaning::WholeMessage,
    }
}

const fn run(sample: u64, bytes: &[u8], context: Option<MessageContext>) -> ByteRunSample<'_> {
    ByteRunSample {
        sample,
        bytes,
        context,
    }
}

fn ctx(session: u64) -> MessageContext {
    MessageContext {
        source: "source-a".to_owned(),
        scope: "scope-a".to_owned(),
        session,
        direction: Direction::FirstToSecond,
    }
}

#[test]
fn delimiter_length_prefix_and_iterator_boundaries() -> TestResult {
    let nl = FramingKind::Delimiter { byte: b'\n' };

    // 1. Delimiter partial tail
    let rep = protocol::extract_boundaries(
        &run(10, b"one\ntwo\nthree", Some(ctx(1))),
        std::slice::from_ref(&nl),
    )?;
    let [c] = rep.candidates.as_slice() else {
        return Err("expected 1 delimiter candidate".into());
    };
    assert_eq!(
        (c.status, c.frame_count, c.trailing),
        (BoundaryStatus::IncompleteTail, 2, Some(range(8, 13)))
    );
    assert_eq!(c.frames, [range(0, 4), range(4, 8)]);

    // 2. Iterator visits all frames, incomplete tails, and invalid zero-size rules
    assert_eq!(
        protocol::frame_boundaries(&b"x\n".repeat(300), &nl).count(),
        300
    );
    assert_eq!(
        protocol::frame_boundaries(b"one\ntwo", &nl).collect::<Vec<_>>(),
        [
            FrameBoundary::Frame(range(0, 4)),
            FrameBoundary::Tail {
                range: range(4, 7),
                status: BoundaryStatus::IncompleteTail
            },
        ]
    );
    assert_eq!(
        protocol::frame_boundaries(b"abc", &FramingKind::FixedSize { bytes: 0 })
            .collect::<Vec<_>>(),
        [FrameBoundary::Tail {
            range: range(0, 3),
            status: BoundaryStatus::InvalidCandidate
        }]
    );

    // 3. Single-byte and 8-byte BE length-prefix framing
    let rep = protocol::extract_boundaries(&run(11, b"\x04one\x04two", Some(ctx(1))), &[lp(0, 1)])?;
    let [c] = rep.candidates.as_slice() else {
        return Err("expected 1 length candidate".into());
    };
    assert_eq!(
        (c.status, c.frame_count, c.trailing),
        (BoundaryStatus::Complete, 2, None)
    );
    assert_eq!(c.frames, [range(0, 4), range(4, 8)]);

    let mut wide = Vec::new();
    wide.extend_from_slice(&15_u64.to_be_bytes());
    wide.extend_from_slice(b"first!\n");
    wide.extend_from_slice(&16_u64.to_be_bytes());
    wide.extend_from_slice(b"second!\n");
    let wide_run = run(18, &wide, None);
    let wide_hyp = lp(0, 8);
    let exp = protocol::extract_boundaries(&wide_run, std::slice::from_ref(&wide_hyp))?;
    let [c] = exp.candidates.as_slice() else {
        return Err("expected 1 explicit wide candidate".into());
    };
    assert_eq!((c.status, c.frame_count), (BoundaryStatus::Complete, 2));
    assert!(
        protocol::infer_run_boundaries(&wide_run)?
            .candidates
            .iter()
            .any(|c| c.kind == wide_hyp
                && c.status == BoundaryStatus::Complete
                && c.frame_count == 2)
    );
    Ok(())
}

#[test]
fn frame_candidate_and_report_byte_budgets_enforce_bounds() -> TestResult {
    let nl = FramingKind::Delimiter { byte: b'\n' };
    let cand_sz = std::mem::size_of::<BoundaryCandidate>();
    let range_sz = std::mem::size_of::<ByteRange>();

    // 1. Frame retention and candidate search budgets are independent
    let r = run(16, b"a\nb\nc\n", None);
    let mut lim = ProtocolLimits {
        max_retained_frames: 2,
        ..ProtocolLimits::default()
    };
    let exp = protocol::extract_boundaries_with_limits(&r, std::slice::from_ref(&nl), lim)?;
    assert!(
        exp.search_exhaustive_within_plan
            && !exp.report_details_complete
            && exp.omitted_candidates == 0
    );
    let [c] = exp.candidates.as_slice() else {
        return Err("expected 1 candidate".into());
    };
    assert_eq!((c.frame_count, c.frames.len(), c.omitted_frames), (3, 2, 1));

    lim.max_retained_frames = 256;
    lim.max_candidates = 1;
    let inf = protocol::infer_run_boundaries_with_limits(&r, lim)?;
    assert!(!inf.search_exhaustive_within_plan && inf.report_details_complete);
    assert!(inf.omitted_candidates > 0 && inf.candidates.len() == 1);

    // 2. Large frame limit with tight exact report budget succeeds completely
    let small = protocol::extract_boundaries_with_limits(
        &run(17, b"a\n", None),
        std::slice::from_ref(&nl),
        ProtocolLimits {
            max_samples: 1,
            max_candidates: 1,
            max_retained_frames: 1_000_000,
            max_report_bytes: cand_sz + range_sz,
            ..ProtocolLimits::default()
        },
    )?;
    assert!(small.report_details_complete);
    let [c] = small.candidates.as_slice() else {
        return Err("expected 1 candidate".into());
    };
    assert_eq!((c.frame_count, c.frames.len(), c.omitted_frames), (1, 1, 0));

    // 3. Shared preview budget partitions counts across candidates
    let part = protocol::extract_boundaries_with_limits(
        &run(18, b"a\nb\nc\n", None),
        &[nl, FramingKind::FixedSize { bytes: 2 }],
        ProtocolLimits {
            max_candidates: 2,
            max_retained_frames: 3,
            max_report_bytes: 2 * cand_sz + 2 * range_sz,
            ..ProtocolLimits::default()
        },
    )?;
    assert!(!part.report_details_complete);
    let [c0, c1] = part.candidates.as_slice() else {
        return Err("expected 2 candidates".into());
    };
    assert_eq!(
        (c0.frame_count, c0.omitted_frames, c0.frames.len()),
        (3, 1, 2)
    );
    assert_eq!(
        (c1.frame_count, c1.omitted_frames, c1.frames.len()),
        (3, 3, 0)
    );
    assert_eq!((part.aliases.len(), part.omitted_alias_candidates), (0, 2));
    Ok(())
}

#[test]
fn report_budget_bounds_candidate_and_alias_metadata() -> TestResult {
    let cand_sz = std::mem::size_of::<BoundaryCandidate>();
    let range_sz = std::mem::size_of::<ByteRange>();
    let alias_sz = std::mem::size_of::<BoundaryAliasGroup>();
    // 4. Report budget bounds candidate & alias metadata
    let hyps = vec![FramingKind::FixedSize { bytes: 2 }; 5];
    let cap_lim = ProtocolLimits {
        max_candidates: 5,
        max_retained_frames: 1,
        max_report_bytes: 2 * cand_sz + 2 * range_sz + alias_sz + 2 * std::mem::size_of::<usize>(),
        ..ProtocolLimits::default()
    };
    let rep = protocol::extract_boundaries_with_limits(&run(180, b"a\nb\n", None), &hyps, cap_lim)?;
    assert_eq!(
        (
            rep.evaluated_candidates,
            rep.candidates.len(),
            rep.omitted_candidate_details,
            rep.omitted_candidates
        ),
        (5, 2, 3, 0)
    );
    assert!(rep.search_exhaustive_within_plan && !rep.report_details_complete);
    let [f0, f1] = rep.candidates.as_slice() else {
        return Err("expected 2 retained candidates".into());
    };
    assert_eq!(
        (f0.kind.clone(), f1.kind.clone()),
        (
            FramingKind::FixedSize { bytes: 2 },
            FramingKind::FixedSize { bytes: 2 }
        )
    );
    assert_eq!((f0.omitted_frames, f1.omitted_frames), (1, 1));
    let [alias] = rep.aliases.as_slice() else {
        return Err("expected 1 alias group".into());
    };
    assert_eq!(alias.candidate_indices, [0, 1]);
    let retained_bytes = rep.candidates.len() * cand_sz
        + rep
            .candidates
            .iter()
            .map(|c| c.frames.len() * range_sz)
            .sum::<usize>()
        + rep.aliases.len() * alias_sz
        + rep
            .aliases
            .iter()
            .map(|g| g.candidate_indices.len() * std::mem::size_of::<usize>())
            .sum::<usize>();
    assert!(retained_bytes <= cap_lim.max_report_bytes);
    Ok(())
}

#[test]
fn configured_offsets_alias_divergence_and_invalid_runs() -> TestResult {
    // 1. Configured maximum prefix offset discovered
    let mut off_bytes = vec![0xa5; 48];
    *off_bytes.get_mut(20).ok_or("b20")? = 24;
    *off_bytes.get_mut(44).ok_or("b44")? = 24;
    let off_rep = protocol::infer_run_boundaries_with_limits(
        &run(181, &off_bytes, None),
        ProtocolLimits {
            max_prefix_offset: 20,
            max_candidates: 1_000,
            ..ProtocolLimits::default()
        },
    )?;
    assert!(off_rep.candidates.iter().any(|c| c.kind == lp(20, 1)
        && c.status == BoundaryStatus::Complete
        && c.frame_count == 2));

    // 2. Distinct inferred hypotheses carry observations and limitations
    let inf = protocol::infer_run_boundaries_with_limits(
        &run(12, b"\x04A\nB\x04C\nD", Some(ctx(2))),
        ProtocolLimits::default(),
    )?;
    assert!(
        !inf.candidates.is_empty()
            && inf
                .candidates
                .iter()
                .any(|c| c.kind == FramingKind::Delimiter { byte: b'\n' })
            && !inf.next_observation.is_empty()
            && !inf.limitations.is_empty()
    );

    // 3. Alias detection inspects full boundaries beyond retained preview
    let mut div = vec![2; 519];
    *div.get_mut(513).ok_or("b513")? = 3;
    *div.get_mut(514).ok_or("b514")? = 3;
    let div_rep = protocol::extract_boundaries(&run(15, &div, None), &[lp(0, 1), lp(1, 1)])?;
    let [d0, d1] = div_rep.candidates.as_slice() else {
        return Err("expected 2 hypotheses".into());
    };
    assert_eq!(
        (
            d0.frame_count,
            d1.frame_count,
            d0.omitted_frames,
            d1.omitted_frames
        ),
        (259, 259, 3, 3)
    );
    assert_eq!(d0.frames, d1.frames);
    assert_eq!(div_rep.aliases, []);

    // 4. Invalid candidate and oversized run
    let inv = protocol::extract_boundaries(&run(13, b"\x00abc", None), &[lp(0, 1)])?;
    assert_eq!(
        inv.candidates.first().map(|c| c.status),
        Some(BoundaryStatus::InvalidCandidate)
    );
    let huge = vec![0; protocol::MAX_PROTOCOL_RUN_BYTES + 1];
    assert!(matches!(
        protocol::infer_run_boundaries(&run(14, &huge, None)),
        Err(ProtocolError::RunTooLarge { .. })
    ));
    Ok(())
}
