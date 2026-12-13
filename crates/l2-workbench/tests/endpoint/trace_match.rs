use super::{
    check_tcp, check_udp, client_tcp, client_udp, frames_case,
    support::{TestResult, UDP_FLOW},
    synthetic_tcp_frames, trace_sendto,
};
use l2_workbench::endpoint::{TraceMatchStatus as S, correlate_trace_with_capture};

#[test]
fn trace_match_differential() -> TestResult {
    let bits = |v: usize, n: usize| -> Vec<u8> {
        (0..n)
            .map(|o| if v & (1 << o) == 0 { b'A' } else { b'B' })
            .collect()
    };
    for h_len in 1..=7 {
        for h_bits in 0..1_usize << h_len {
            let hay = bits(h_bits, h_len);
            let (case, rec, src) = frames_case("differential.pcap", &[client_udp(&hay)?], 1)?;
            for n_len in 1..=5 {
                for n_bits in 0..1_usize << n_len {
                    let needle = bits(n_bits, n_len);
                    let cnt = u64::try_from(hay.windows(n_len).filter(|w| *w == needle).count())?;
                    let st = match cnt {
                        0 => S::BytesNotObserved,
                        1 => S::ExactUniqueMatch,
                        _ => S::Ambiguous,
                    };
                    check_udp(&rec, &case, Some(&src), UDP_FLOW, &needle, st, cnt)?;
                }
            }
        }
    }
    Ok(())
}

#[test]
fn short_then_match_and_cache_collision() -> TestResult {
    let (case, rec, src) = frames_case(
        "lazy-matcher.pcap",
        &[client_udp(b"A")?, client_udp(b"ABC")?],
        1,
    )?;
    let res = check_udp(
        &rec,
        &case,
        Some(&src),
        UDP_FLOW,
        b"ABC",
        S::ExactUniqueMatch,
        1,
    )?;
    assert_eq!(res.captured_ranges.first().map(|r| r.packet), Some(2));

    let match_bytes = b"HELLOWORLD";
    let collision_bytes = b"XELLOWORLD";
    assert_eq!(match_bytes.get(2..), collision_bytes.get(2..));
    let (case, rec, src) = frames_case("cache-collision.pcap", &[client_udp(match_bytes)?], 1)?;
    let mut trace = trace_sendto(UDP_FLOW, match_bytes)?;
    let first = trace.events.first().ok_or("event missing")?.clone();
    let (mut col, mut rep) = (first.clone(), first.clone());
    col.bytes = collision_bytes.to_vec();
    col.source_range.offset = 100;
    rep.source_range.offset = 200;
    trace.events = vec![first, col, rep];
    let results = correlate_trace_with_capture(&trace, &rec, &case, Some(&src));
    let statuses: Vec<_> = results.iter().map(|r| r.status).collect();
    assert_eq!(
        statuses,
        [
            S::ExactUniqueMatch,
            S::BytesNotObserved,
            S::ExactUniqueMatch
        ]
    );
    assert_eq!(results.get(1).map(|r| r.candidate_count), Some(0));
    assert_eq!(
        results.get(2).map(|r| &r.trace_source_range),
        trace.events.get(2).map(|e| &e.source_range)
    );
    Ok(())
}

#[test]
fn udp_origin_coverage_and_tcp_gap_ambiguity() -> TestResult {
    let (case, mut rec, src) = frames_case("udp-origins.pcap", &[client_udp(b"HELLO")?], 1)?;
    let origin = rec
        .udp
        .first()
        .and_then(|m| m.origins.first())
        .ok_or("UDP origin")?
        .clone();
    assert_eq!(origin.length, 5);
    for length in [5, 4, 0] {
        let msg = rec.udp.first_mut().ok_or("UDP message")?;
        msg.origins.clear();
        if length > 0 {
            let mut partial = origin.clone();
            partial.length = length;
            msg.origins.push(partial);
        }
        let st = if length == 5 {
            S::ExactUniqueMatch
        } else {
            S::CaptureProvenanceUnavailable
        };
        let res = check_udp(&rec, &case, Some(&src), UDP_FLOW, b"HELLO", st, 1)?;
        if length == 5 {
            let r = res.captured_ranges.first().ok_or("range missing")?;
            assert_eq!(res.captured_ranges.len(), 1);
            assert_eq!((&r.source, r.packet, r.offset, r.length), (&src, 1, 42, 5));
        } else {
            assert!(res.captured_ranges.is_empty(), "origin length {length}");
        }
    }

    let mut frames = synthetic_tcp_frames(false)?;
    frames.push(client_tcp(111, 0x18, b"ELLO")?);
    let (case, mut rec, src) = frames_case("tcp-gap-ambiguity.pcap", &frames, 1)?;
    let stream = rec
        .sessions
        .first_mut()
        .and_then(|s| s.directions.first_mut())
        .ok_or("stream")?;
    assert_eq!(stream.runs().len(), 2);
    stream.origins.retain(|o| o.packet != 4);
    for (needle, st, cnt) in [
        (b"HELLO".as_slice(), S::CaptureProvenanceUnavailable, 1),
        (b"ELLO", S::Ambiguous, 2),
    ] {
        assert_eq!(
            check_tcp(&rec, &case, Some(&src), needle, st, cnt)?.captured_ranges,
            []
        );
    }
    Ok(())
}
