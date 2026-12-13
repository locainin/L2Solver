use l2_workbench::protocol::{
    self, ByteOrder, CorrelationStatus, Direction, FramingKind, LengthMeaning, MessageContext,
    MessageRole, MessageSample, ProtocolError, ProtocolLimits,
};
use std::error::Error;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn ctx(source: &str, session: u64, direction: Direction) -> MessageContext {
    MessageContext {
        source: source.to_owned(),
        scope: "scope-a".to_owned(),
        session,
        direction,
    }
}

fn scoped(
    sample: u64,
    role: MessageRole,
    bytes: &[u8],
    session: u64,
    dir: Direction,
) -> MessageSample<'_> {
    MessageSample {
        sample,
        role,
        bytes,
        context: Some(ctx("source-a", session, dir)),
    }
}

fn req(sample: u64, session: u64, bytes: &[u8]) -> MessageSample<'_> {
    scoped(
        sample,
        MessageRole::Request,
        bytes,
        session,
        Direction::FirstToSecond,
    )
}

fn resp(sample: u64, session: u64, bytes: &[u8]) -> MessageSample<'_> {
    scoped(
        sample,
        MessageRole::Response,
        bytes,
        session,
        Direction::SecondToFirst,
    )
}

fn session_ids(ids: &[u64], samples: &[MessageSample<'_>]) -> Vec<u64> {
    ids.iter()
        .filter_map(|&id| {
            samples
                .iter()
                .find(|s| s.sample == id)
                .and_then(|s| s.context.as_ref())
                .map(|c| c.session)
        })
        .collect()
}

#[test]
fn equal_fields_enforce_session_direction_and_source_boundaries() -> TestResult {
    // 1. Cross-session equal without cross-matching
    let cross = [
        req(1, 1, b"\x11q"),
        resp(2, 1, b"r\x11"),
        req(3, 2, b"\x12s"),
        resp(4, 2, b"t\x12"),
        req(5, 3, b"\x2aQ"),
        req(6, 4, b"\x2aS"),
        resp(7, 4, b"R\x2a"),
        resp(8, 4, b"T\x2a"),
    ];
    let rep = protocol::correlate_fields(&cross, 0, 1, 1)?;
    let [first, second] = rep.holdout.transitions.as_slice() else {
        return Err("expected two holdout response transitions".into());
    };
    assert_eq!(
        (
            first.status,
            first.request_sample,
            first.equal_outside_context_count,
            first.cross_session_equal_count,
            first.equal_outside_context_requests.as_slice()
        ),
        (CorrelationStatus::Unique, Some(6), 1, 1, [5].as_slice())
    );
    assert_eq!(
        (
            second.status,
            second.candidate_count,
            second.cross_session_equal_count,
            second.equal_outside_context_requests.as_slice()
        ),
        (CorrelationStatus::CrossSessionEqual, 0, 1, [5].as_slice())
    );

    // 2. Same-direction response reported as ContextMismatch
    let dir_bad = [
        req(1, 1, b"\x2aQ"),
        scoped(
            2,
            MessageRole::Response,
            b"R\x2a",
            1,
            Direction::FirstToSecond,
        ),
        req(3, 2, b"\x10S"),
        resp(4, 2, b"T\x10"),
    ];
    let dir_rep = protocol::correlate_fields(&dir_bad, 0, 1, 1)?;
    let [disc] = dir_rep.discovery.transitions.as_slice() else {
        return Err("expected one discovery transition".into());
    };
    assert_eq!(
        (
            disc.status,
            disc.equal_outside_context_count,
            disc.cross_session_equal_count,
            disc.equal_outside_context_requests.as_slice()
        ),
        (CorrelationStatus::ContextMismatch, 1, 0, [1].as_slice())
    );
    Ok(())
}

#[test]
fn different_source_reports_context_mismatch() -> TestResult {
    // 3. Different source reported as ContextMismatch
    let src_bad = [
        req(1, 1, b"\x10q"),
        resp(2, 1, b"r\x10"),
        req(3, 2, b"\x20s"),
        resp(4, 2, b"t\x20"),
        MessageSample {
            sample: 5,
            role: MessageRole::Request,
            bytes: b"\x2aQ",
            context: Some(ctx("source-b", 3, Direction::FirstToSecond)),
        },
        resp(6, 4, b"R\x2a"),
    ];
    let src_rep = protocol::correlate_fields(&src_bad, 0, 1, 1)?;
    let [tr] = src_rep.holdout.transitions.as_slice() else {
        return Err("expected one holdout response transition".into());
    };
    assert_eq!(
        (
            tr.status,
            tr.equal_outside_context_count,
            tr.cross_session_equal_count,
            tr.equal_outside_context_requests.as_slice()
        ),
        (CorrelationStatus::ContextMismatch, 1, 0, [5].as_slice())
    );
    Ok(())
}

#[test]
fn complete_session_holdout_split_and_partial_context_rejection() -> TestResult {
    let msgs = [
        req(1, 1, b"\x11q"),
        resp(2, 1, b"r\x11"),
        req(3, 2, b"\x22s"),
        resp(4, 2, b"t\x22"),
        req(5, 3, b"\x33u"),
        resp(6, 3, b"v\x33"),
        req(7, 4, b"\x44w"),
        resp(8, 4, b"x\x44"),
    ];
    let report = protocol::infer_framing(&msgs)?;
    let disc = session_ids(&report.discovery_samples, &msgs);
    let hold = session_ids(&report.holdout_samples, &msgs);
    assert_eq!(
        (disc.as_slice(), hold.as_slice()),
        ([1, 1, 2, 2].as_slice(), [3, 3, 4, 4].as_slice())
    );
    assert!(disc.iter().all(|id| !hold.contains(id)));

    let partial = [
        scoped(
            1,
            MessageRole::Unclassified,
            b"a",
            1,
            Direction::FirstToSecond,
        ),
        MessageSample {
            sample: 2,
            role: MessageRole::Unclassified,
            bytes: b"b",
            context: None,
        },
        scoped(
            3,
            MessageRole::Unclassified,
            b"c",
            2,
            Direction::FirstToSecond,
        ),
        scoped(
            4,
            MessageRole::Unclassified,
            b"d",
            2,
            Direction::FirstToSecond,
        ),
    ];
    assert!(matches!(
        protocol::infer_framing(&partial),
        Err(ProtocolError::IncompleteContext { sample: 2 })
    ));
    Ok(())
}

#[test]
fn correlation_aliases_large_ceilings_and_counterexample_preview_bounds() -> TestResult {
    // 1. Aliases and holdout counterexamples
    let aliased = [
        req(1, 1, b"\x01\x01q"),
        resp(2, 1, b"r\x01\x01"),
        req(3, 2, b"\x02\x02s"),
        resp(4, 2, b"t\x02\x02"),
        req(5, 3, b"\x03\x04u"),
        resp(6, 3, b"v\x05\x06"),
        req(7, 4, b"\x04\x06w"),
        resp(8, 4, b"x\x07\x08"),
    ];
    let rep = protocol::infer_correlation_candidates(&aliased, ProtocolLimits::default())?;
    let cand = rep
        .candidates
        .iter()
        .find(|c| c.request_offset == 0 && c.response_offset == 1 && c.width == 1)
        .ok_or("missing first field candidate")?;
    let alias = cand
        .aliases
        .iter()
        .find(|a| a.request_offset == 1 && a.response_offset == 2 && a.width == 1)
        .ok_or("missing alias")?;
    assert_eq!(
        (
            cand.discovery.supported_sessions,
            cand.holdout.counterexample_count,
            cand.holdout.counterexamples.len(),
            alias.discovery_supported_sessions
        ),
        (2, 2, 2, 2)
    );
    assert_ne!(rep.next_observation, "");
    Ok(())
}

#[test]
fn large_message_ceiling_and_counterexample_preview_bounds() -> TestResult {
    // 2. Configured message ceiling above 64 KiB
    let mut big_msgs = Vec::new();
    for delta in 0_usize..4 {
        let len = 66_000 + delta;
        let mut buf = vec![0x5a; len];
        buf.get_mut(..4)
            .ok_or("len field")?
            .copy_from_slice(&u32::try_from(len)?.to_be_bytes());
        big_msgs.push(buf);
    }
    let big_samples: Vec<_> = big_msgs
        .iter()
        .enumerate()
        .map(|(i, b)| MessageSample {
            sample: (i + 1) as u64,
            role: MessageRole::Unclassified,
            bytes: b,
            context: None,
        })
        .collect();
    let big_rep = protocol::infer_framing_with_limits(
        &big_samples,
        ProtocolLimits {
            max_message_bytes: 70_000,
            max_total_bytes: 280_006,
            ..ProtocolLimits::default()
        },
    )?;
    assert!(big_rep.candidates.iter().any(|c| {
        c.kind
            == FramingKind::LengthPrefix {
                offset: 0,
                width: 4,
                byte_order: ByteOrder::BigEndian,
                meaning: LengthMeaning::WholeMessage,
            }
            && c.discovery.supported == 2
            && c.holdout.supported == 2
    }));

    // 3. Counterexample preview caps retained examples to 16 across 40 sessions
    let mut owned = Vec::new();
    for s in 1_u64..=40 {
        let v = u8::try_from(s)?;
        let rv = if s <= 20 { v } else { v.wrapping_add(100) };
        owned.push((
            s * 2 - 1,
            MessageRole::Request,
            [v, 0xee],
            s,
            Direction::FirstToSecond,
        ));
        owned.push((
            s * 2,
            MessageRole::Response,
            [rv, 0xff],
            s,
            Direction::SecondToFirst,
        ));
    }
    let prev_samples: Vec<_> = owned
        .iter()
        .map(|(id, role, bytes, s, dir)| scoped(*id, *role, bytes, *s, *dir))
        .collect();
    let prev_rep =
        protocol::infer_correlation_candidates(&prev_samples, ProtocolLimits::default())?;
    let cand = prev_rep
        .candidates
        .iter()
        .find(|c| c.request_offset == 0 && c.response_offset == 0 && c.width == 1)
        .ok_or("missing byte-0 candidate")?;
    assert_eq!(
        (
            cand.holdout.counterexample_count,
            cand.holdout.counterexamples.len(),
            cand.holdout.omitted_counterexamples
        ),
        (20, 16, 4)
    );
    Ok(())
}
