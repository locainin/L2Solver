use super::helpers::*;
use super::support::{
    ALT_UDP_FLOW, CLIENT_IP, IPV6_CLIENT, IPV6_SERVER, SERVER_IP, TestResult, UDP_FLOW,
    strace_sendto_line,
};
use l2_workbench::{
    endpoint::{IoDirection, TraceMatchStatus as S, correlate_trace_with_capture, parse_strace},
    evidence::Case,
    reconstruction::HandshakeStatus,
    sha256,
};

#[test]
fn trace_tcp_exact_repeated_and_matches() -> TestResult {
    let (case, rec) = synthetic_capture(false)?;
    let src = capture_source_id(&case)?;
    let exact = check_tcp(&rec, &case, Some(src), b"HELLO", S::ExactUniqueMatch, 1)?;
    assert_eq!(exact.captured_ranges.first().map(|r| r.packet), Some(4));
    check_tcp(&rec, &case, Some(src), b"NO", S::BytesNotObserved, 0)?;

    let mut frames = synthetic_tcp_frames(true)?;
    frames.push(client_tcp(111, 0x18, b"HELLO")?);
    let (case, rec, src) = frames_case("repeated.pcap", &frames, 1)?;
    assert_eq!(
        check_tcp(&rec, &case, Some(&src), b"HELLO", S::Ambiguous, 3)?.captured_ranges,
        []
    );

    let mut frames = synthetic_tcp_frames(false)?;
    frames.push(client_tcp(106, 0x18, b"AAAAA")?);
    let (case, rec, src) = frames_case("tcp-match.pcap", &frames, 1)?;
    for &(needle, count, status) in &[
        (b"AAA".as_slice(), 3, S::Ambiguous),
        (b"AA", 4, S::Ambiguous),
        (b"A", 5, S::Ambiguous),
        (b"AAAAA", 1, S::ExactUniqueMatch),
        (b"Z", 0, S::BytesNotObserved),
        (b"AAAAAA", 0, S::BytesNotObserved),
    ] {
        let res = check_tcp(&rec, &case, Some(&src), needle, status, count)?;
        if status == S::ExactUniqueMatch {
            assert_eq!(res.captured_ranges.first().map(|r| r.packet), Some(5));
        }
    }
    Ok(())
}

#[test]
fn trace_tcp_gaps_splits_and_overflow() -> TestResult {
    let mut gap = tcp_handshake_frames()?;
    gap.extend([client_tcp(101, 0x18, b"AB")?, client_tcp(105, 0x18, b"CD")?]);
    let (case, rec, src) = frames_case("tcp-gap.pcap", &gap, 1)?;
    check_tcp(&rec, &case, Some(&src), b"BC", S::CaptureIncomplete, 0)?;

    let mut split = tcp_handshake_frames()?;
    split.extend([client_tcp(101, 0x18, b"AB")?, client_tcp(103, 0x18, b"CD")?]);
    let (case, rec, src) = frames_case("split-ranges.pcap", &split, 1)?;
    let res = check_tcp(&rec, &case, Some(&src), b"ABCD", S::ExactUniqueMatch, 1)?;
    let off = |n: usize| -> TestResult<u64> {
        let sum: usize = split.iter().take(n).map(|f| f.bytes().len()).sum();
        Ok(u64::try_from(
            sum.checked_add(54).ok_or("offset overflow")?,
        )?)
    };
    let ranges: Vec<_> = res
        .captured_ranges
        .iter()
        .map(|r| (r.source.as_str(), r.packet, r.offset, r.length))
        .collect();
    assert_eq!(
        ranges,
        vec![(src.as_str(), 4, off(3)?, 2), (src.as_str(), 5, off(4)?, 2)]
    );

    let (case, mut rec) = synthetic_capture(false)?;
    let src = capture_source_id(&case)?;
    for (span_off, cases) in [
        (
            usize::MAX - 1,
            vec![
                (b"H".as_slice(), 1, S::CaptureProvenanceUnavailable),
                (b"E", 0, S::Ambiguous),
                (b"Z", 0, S::BytesNotObserved),
            ],
        ),
        (
            usize::MAX - 3,
            vec![(b"LL".as_slice(), 0, S::Ambiguous), (b"L", 1, S::Ambiguous)],
        ),
    ] {
        rec.sessions
            .first_mut()
            .and_then(|s| s.directions.first_mut())
            .and_then(|d| d.coverage.as_mut())
            .and_then(|c| c.spans.iter_mut().find(|s| s.bytes.is_some()))
            .ok_or("observed TCP span missing")?
            .offset = span_off;
        for (needle, count, status) in cases {
            check_tcp(&rec, &case, Some(src), needle, status, count)?;
        }
    }
    Ok(())
}

#[test]
fn trace_udp_overlap_and_single_byte_matches() -> TestResult {
    for &(payload, needle, count, status) in &[
        (
            b"ABABABABABA".as_slice(),
            b"ABABA".as_slice(),
            4,
            S::Ambiguous,
        ),
        (b"ABACABACABABACABAC", b"ABAC", 4, S::Ambiguous),
        (b"UNIQUE", b"UNIQUE", 1, S::ExactUniqueMatch),
        (b"SHORT", b"LONGER", 0, S::BytesNotObserved),
    ] {
        let (case, rec, src) = frames_case("overlap.pcap", &[client_udp(payload)?], 1)?;
        check_udp(&rec, &case, Some(&src), UDP_FLOW, needle, status, count)?;
    }

    let (case, rec, src) = frames_case("byte-match.pcap", &[client_udp(b"AZA")?], 1)?;
    for &(needle, status, count, offset) in &[
        (b"Z".as_slice(), S::ExactUniqueMatch, 1, Some(43)),
        (b"A", S::Ambiguous, 2, None),
        (b"Q", S::BytesNotObserved, 0, None),
    ] {
        let res = check_udp(&rec, &case, Some(&src), UDP_FLOW, needle, status, count)?;
        assert_eq!(res.captured_ranges.first().map(|r| r.offset), offset);
    }

    let (case, rec, src) = frames_case(
        "byte-messages.pcap",
        &[client_udp(b"Z")?, client_udp(b"Z")?],
        1,
    )?;
    check_udp(&rec, &case, Some(&src), UDP_FLOW, b"Z", S::Ambiguous, 2)?;
    Ok(())
}

#[test]
fn trace_duplicate_and_unusable_events() -> TestResult {
    let (case, rec, src) = frames_case("duplicates.pcap", &[client_udp(b"HELLOWORLD")?], 1)?;
    let l1 = strace_sendto_line(UDP_FLOW, b"HELLO");
    let l2 = strace_sendto_line(UDP_FLOW, b"WORLD");
    let l3 = strace_sendto_line("192.0.2.10:40000->198.51.100.20:54", b"HELLO");
    let trace_bytes: Vec<u8> = [&l1, &l2, &l3, &l1, &l2]
        .into_iter()
        .flatten()
        .copied()
        .collect();
    let trace = parse_strace(&trace_bytes)?;
    let corrs = correlate_trace_with_capture(&trace, &rec, &case, Some(&src));
    let (c0, c1, c2) = (
        corrs.first().ok_or("c0")?,
        corrs.get(1).ok_or("c1")?,
        corrs.get(2).ok_or("c2")?,
    );
    assert_eq!(
        (
            c0.status,
            c0.candidate_count,
            c0.captured_ranges.first().map(|r| r.packet)
        ),
        (S::ExactUniqueMatch, 1, Some(1))
    );
    assert_eq!((c1.status, c1.candidate_count), (S::ExactUniqueMatch, 1));
    assert_ne!(c0.captured_ranges, c1.captured_ranges);
    assert_eq!((c2.status, c2.candidate_count), (S::NoMatchingFlow, 0));
    for (ev, c) in trace.events.iter().zip(&corrs) {
        assert_eq!(c.trace_source_range, ev.source_range);
    }
    assert_same_except_trace_range(c0, corrs.get(3).ok_or("c3")?);
    assert_same_except_trace_range(c1, corrs.get(4).ok_or("c4")?);

    let (case, rec, src) = frames_case("unusable.pcap", &[client_udp(b"HELLO")?], 1)?;
    let mut trace = trace_sendto(UDP_FLOW, b"HELLO")?;
    let valid = trace.events.first().ok_or("event missing")?.clone();
    let (mut inc, mut empty, mut nosock, mut rep) =
        (valid.clone(), valid.clone(), valid.clone(), valid.clone());
    inc.bytes_complete = false;
    empty.bytes.clear();
    nosock.socket = None;
    for (i, ev) in [&mut inc, &mut empty, &mut nosock, &mut rep]
        .into_iter()
        .enumerate()
    {
        ev.source_range.offset = u64::try_from(i + 1)?.saturating_mul(100);
    }
    trace.events = vec![valid, inc, empty, nosock, rep];
    let corrs = correlate_trace_with_capture(&trace, &rec, &case, Some(&src));
    let statuses: Vec<_> = corrs.iter().map(|c| c.status).collect();
    assert_eq!(
        statuses,
        [
            S::ExactUniqueMatch,
            S::IncompleteTraceBytes,
            S::NoTransferredBytes,
            S::FlowUnavailable,
            S::ExactUniqueMatch
        ]
    );
    for (ev, c) in trace.events.iter().zip(&corrs) {
        assert_eq!(c.trace_source_range, ev.source_range);
    }
    assert!(
        corrs
            .iter()
            .skip(1)
            .take(3)
            .all(|c| c.candidate_count == 0 && c.captured_ranges.is_empty())
    );
    assert_same_except_trace_range(corrs.first().ok_or("first")?, corrs.last().ok_or("last")?);
    Ok(())
}

#[test]
fn trace_index_boundary() -> TestResult {
    let mut frames: Vec<_> = (0_u16..31)
        .map(|o| udp_frame(CLIENT_IP, SERVER_IP, 40_000 + o, 53, b"MATCH"))
        .collect::<Result<_, _>>()?;
    frames.push(udp6_frame(IPV6_CLIENT, IPV6_SERVER, 40_000, 53, b"MATCH")?);
    frames.push(client_udp(b"MATCH")?);
    let (case, rec, src) = frames_case("indexed.pcap", &frames, 1)?;
    let mut buf = (0_u16..31).fold(Vec::new(), |mut b, o| {
        let ep = format!("192.0.2.10:{}->198.51.100.20:53", 40_000 + o);
        b.extend_from_slice(&strace_sendto_line(&ep, b"MATCH"));
        b
    });
    buf.extend_from_slice(&strace_sendto_line(
        "[2001:db8::1]:40000->[2001:db8::2]:53",
        b"MATCH",
    ));
    let trace = parse_strace(&buf)?;
    let mut below = trace.clone();
    below.events.pop().ok_or("event missing")?;
    let unindexed = correlate_trace_with_capture(&below, &rec, &case, Some(&src));
    let corrs = correlate_trace_with_capture(&trace, &rec, &case, Some(&src));
    assert_eq!(
        unindexed.as_slice(),
        corrs.get(..31).ok_or("indexed missing")?
    );
    assert_eq!(corrs.len(), 32);
    for (idx, c) in corrs.iter().enumerate() {
        if idx == 0 {
            assert_eq!((c.status, c.candidate_count), (S::Ambiguous, 2));
            assert_eq!(c.captured_ranges, []);
            continue;
        }
        let r = c.captured_ranges.first().ok_or("range missing")?;
        let (pkt, off) = if idx == 31 {
            (32, 31 * 47 + 62)
        } else {
            (idx + 1, idx * 47 + 42)
        };
        assert_eq!((c.status, c.candidate_count), (S::ExactUniqueMatch, 1));
        assert_eq!(
            (r.packet, r.offset, r.length),
            (u64::try_from(pkt)?, u64::try_from(off)?, 5)
        );
        assert_eq!(r.source, src);
        assert_eq!(
            c.trace_source_range,
            trace.events.get(idx).ok_or("event missing")?.source_range
        );
    }
    Ok(())
}

#[test]
fn trace_tcp_index() -> TestResult {
    let (mut frames, mut trace_bytes) = (Vec::new(), Vec::new());
    for flow in 0_u16..16 {
        let (port, ob, ib) = (
            40_000 + flow,
            0x80 + u8::try_from(flow)?,
            0xa0 + u8::try_from(flow)?,
        );
        frames.extend([
            tcp_frame(CLIENT_IP, SERVER_IP, port, 443, 100, 0x02, b"")?,
            tcp_frame(SERVER_IP, CLIENT_IP, 443, port, 500, 0x12, b"")?,
            tcp_frame(CLIENT_IP, SERVER_IP, port, 443, 101, 0x10, b"")?,
            tcp_frame(CLIENT_IP, SERVER_IP, port, 443, 101, 0x18, &[ob])?,
            tcp_frame(SERVER_IP, CLIENT_IP, 443, port, 501, 0x18, &[ib])?,
        ]);
        trace_bytes.extend_from_slice(&strace_tcp_flow(
            IoDirection::OutOfProcess,
            port,
            443,
            &[ob],
        ));
        trace_bytes.extend_from_slice(&strace_tcp_flow(IoDirection::IntoProcess, port, 443, &[ib]));
    }
    trace_bytes.extend_from_slice(&strace_tcp_bytes(IoDirection::OutOfProcess, 444, &[0x80]));
    let (case, mut rec, src) = frames_case("indexed-tcp.pcap", &frames, 1)?;
    let trace = parse_strace(&trace_bytes)?;
    let corrs = correlate_trace_with_capture(&trace, &rec, &case, Some(&src));
    assert_eq!(corrs.len(), 33);
    for (idx, c) in corrs
        .get(..32)
        .ok_or("TCP corrs missing")?
        .iter()
        .enumerate()
    {
        let pkt = idx / 2 * 5 + if idx % 2 == 0 { 4 } else { 5 };
        assert_eq!((c.status, c.candidate_count), (S::ExactUniqueMatch, 1));
        assert_eq!(
            c.captured_ranges.first().map(|r| r.packet),
            Some(u64::try_from(pkt)?)
        );
    }
    let missing = corrs.get(32).ok_or("missing-flow missing")?;
    assert_eq!(
        (missing.status, missing.candidate_count),
        (S::NoMatchingFlow, 0)
    );

    assert_eq!(rec.sessions.len(), 16);
    for session in &mut rec.sessions {
        session.handshake.status = HandshakeStatus::Ambiguous;
    }
    let amb = correlate_trace_with_capture(&trace, &rec, &case, Some(&src));
    assert!(
        amb.get(..32)
            .ok_or("amb missing")?
            .iter()
            .all(|c| c.status == S::Ambiguous
                && c.candidate_count == 1
                && c.captured_ranges.is_empty())
    );
    assert_eq!(
        amb.get(32).ok_or("amb32 missing")?.status,
        S::CaptureIncomplete
    );
    Ok(())
}

#[test]
fn trace_ambiguity_provenance_and_incomplete() -> TestResult {
    let (case, mut rec) = synthetic_capture(false)?;
    rec.sessions
        .first_mut()
        .ok_or("session missing")?
        .generation_ambiguous = true;
    let res = check_tcp(
        &rec,
        &case,
        Some(capture_source_id(&case)?),
        b"HELLO",
        S::Ambiguous,
        1,
    )?;
    assert_eq!(res.captured_ranges, []);

    let frames = [
        client_tcp(100, 0x02, b"")?,
        client_tcp(100, 0x02, b"HELLO")?,
        tcp_frame_with_ack(500, 101)?,
        tcp_frame_with_ack(500, 106)?,
    ];
    let (case, rec, src) = frames_case("ambiguous-handshake.pcap", &frames, 1)?;
    let sess = rec.sessions.first().ok_or("missing session")?;
    assert_eq!(sess.handshake.status, HandshakeStatus::Ambiguous);
    assert!(!sess.generation_ambiguous && sess.directions.iter().all(|s| !s.sequence_ambiguous));
    assert_eq!(
        check_tcp(&rec, &case, Some(&src), b"HELLO", S::Ambiguous, 1)?.captured_ranges,
        []
    );

    let frames = synthetic_tcp_frames(false)?;
    let raw: Vec<u8> = frames
        .iter()
        .flat_map(|f| f.bytes().iter().copied())
        .collect();
    let mut case = Case::new();
    let len = u64::try_from(raw.len())?;
    let src = case.add_source(
        "missing-provenance.pcap",
        "capture",
        len,
        &sha256(&raw),
        None,
    )?;
    let rec = reconstruct(&frames, &src)?;
    let res = check_tcp(
        &rec,
        &case,
        Some(&src),
        b"HELLO",
        S::CaptureProvenanceUnavailable,
        1,
    )?;
    assert_eq!(res.captured_ranges, []);

    let (case, mut rec) = synthetic_capture(false)?;
    rec.complete = false;
    let res = check_tcp(
        &rec,
        &case,
        Some(capture_source_id(&case)?),
        b"HELLO",
        S::CaptureIncomplete,
        1,
    )?;
    assert_eq!(res.captured_ranges.first().map(|r| r.packet), Some(4));
    Ok(())
}

#[test]
fn trace_source_scoping() -> TestResult {
    let (case, rec, src_a, src_b) = two_source_udp_case(b"HELLO")?;
    check_udp(
        &rec,
        &case,
        None,
        UDP_FLOW,
        b"HELLO",
        S::ExactUniqueMatch,
        1,
    )?;
    let exact = check_udp(
        &rec,
        &case,
        Some(&src_a),
        UDP_FLOW,
        b"HELLO",
        S::ExactUniqueMatch,
        1,
    )?;
    let r = exact.captured_ranges.first().ok_or("range missing")?;
    assert_eq!((r.source.as_str(), r.offset), (src_a.as_str(), 42));

    check_udp(
        &rec,
        &case,
        Some(&src_b),
        ALT_UDP_FLOW,
        b"WORLD",
        S::CaptureProvenanceUnavailable,
        0,
    )?;
    check_udp(
        &rec,
        &case,
        Some(&src_b),
        UDP_FLOW,
        b"HELLO",
        S::CaptureProvenanceUnavailable,
        0,
    )?;
    let (case, rec, _, src_b) = two_source_udp_case(b"HELLOHELLO")?;
    check_udp(
        &rec,
        &case,
        Some(&src_b),
        UDP_FLOW,
        b"HELLO",
        S::CaptureProvenanceUnavailable,
        0,
    )?;
    Ok(())
}
