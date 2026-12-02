use super::{
    case_for_frames, reconstruct, strace_tcp_bytes, synthetic_tcp_frames, tcp_frame, trace_sendto,
    udp_frame,
};
use l2_workbench::endpoint::{
    IoDirection, TraceMatchStatus, correlate_trace_with_capture, parse_strace,
};
use std::error::Error;

#[test]
fn trace_match_differential() -> Result<(), Box<dyn Error>> {
    for haystack_length in 1..=7 {
        for haystack_bits in 0..1_usize << haystack_length {
            let haystack = binary_bytes(haystack_bits, haystack_length);
            let frame = udp_frame([192, 0, 2, 10], [198, 51, 100, 20], 40_000, 53, &haystack)?;
            let frames = [frame];
            let (case, source) = case_for_frames("differential.pcap", &frames, 1)?;
            let reconstruction = reconstruct(&frames, &source)?;

            for needle_length in 1..=5 {
                for needle_bits in 0..1_usize << needle_length {
                    let needle = binary_bytes(needle_bits, needle_length);
                    let trace = trace_sendto("192.0.2.10:40000->198.51.100.20:53", &needle)?;
                    let correlations =
                        correlate_trace_with_capture(&trace, &reconstruction, &case, Some(&source));
                    let result = correlations.first().ok_or("correlation missing")?;
                    let count = u64::try_from(
                        haystack
                            .windows(needle.len())
                            .filter(|window| *window == needle)
                            .count(),
                    )?;
                    let status = match count {
                        0 => TraceMatchStatus::BytesNotObserved,
                        1 => TraceMatchStatus::ExactUniqueMatch,
                        _ => TraceMatchStatus::Ambiguous,
                    };
                    assert_eq!(
                        result.candidate_count, count,
                        "haystack={haystack:?} needle={needle:?}"
                    );
                    assert_eq!(
                        result.status, status,
                        "haystack={haystack:?} needle={needle:?}"
                    );
                }
            }
        }
    }
    Ok(())
}

#[test]
fn short_then_match() -> Result<(), Box<dyn Error>> {
    let frames = [
        udp_frame([192, 0, 2, 10], [198, 51, 100, 20], 40_000, 53, b"A")?,
        udp_frame([192, 0, 2, 10], [198, 51, 100, 20], 40_000, 53, b"ABC")?,
    ];
    let (case, source) = case_for_frames("lazy-matcher.pcap", &frames, 1)?;
    let reconstruction = reconstruct(&frames, &source)?;
    let trace = trace_sendto("192.0.2.10:40000->198.51.100.20:53", b"ABC")?;
    let results = correlate_trace_with_capture(&trace, &reconstruction, &case, Some(&source));
    let result = results.first().ok_or("correlation missing")?;

    assert_eq!(result.status, TraceMatchStatus::ExactUniqueMatch);
    assert_eq!(result.candidate_count, 1);
    assert_eq!(
        result.captured_ranges.first().map(|range| range.packet),
        Some(2)
    );
    Ok(())
}

#[test]
fn cache_collision() -> Result<(), Box<dyn Error>> {
    const MATCH: &[u8] = b"HELLOWORLD";
    const COLLISION: &[u8] = b"XELLOWORLD";
    assert_eq!(MATCH.get(2..), COLLISION.get(2..));
    let frame = udp_frame([192, 0, 2, 10], [198, 51, 100, 20], 40_000, 53, MATCH)?;
    let frames = [frame];
    let (case, source) = case_for_frames("cache-collision.pcap", &frames, 1)?;
    let reconstruction = reconstruct(&frames, &source)?;
    let mut trace = trace_sendto("192.0.2.10:40000->198.51.100.20:53", MATCH)?;
    let first = trace.events.first().ok_or("trace event missing")?.clone();
    let mut collision = first.clone();
    collision.bytes = COLLISION.to_vec();
    collision.source_range.offset = 100;
    let mut repeated = first.clone();
    repeated.source_range.offset = 200;
    trace.events = vec![first, collision, repeated];

    let results = correlate_trace_with_capture(&trace, &reconstruction, &case, Some(&source));
    let statuses = results
        .iter()
        .map(|result| result.status)
        .collect::<Vec<_>>();
    assert_eq!(
        statuses,
        [
            TraceMatchStatus::ExactUniqueMatch,
            TraceMatchStatus::BytesNotObserved,
            TraceMatchStatus::ExactUniqueMatch,
        ]
    );
    assert_eq!(results.get(1).map(|result| result.candidate_count), Some(0));
    assert_eq!(
        results.get(2).map(|result| &result.trace_source_range),
        trace.events.get(2).map(|event| &event.source_range)
    );
    Ok(())
}

#[test]
fn udp_origin_coverage() -> Result<(), Box<dyn Error>> {
    let frame = udp_frame([192, 0, 2, 10], [198, 51, 100, 20], 40_000, 53, b"HELLO")?;
    let frames = [frame];
    let (case, source) = case_for_frames("udp-origins.pcap", &frames, 1)?;
    let mut reconstruction = reconstruct(&frames, &source)?;
    let origin = reconstruction
        .udp
        .first()
        .and_then(|message| message.origins.first())
        .ok_or("UDP origin missing")?
        .clone();
    assert_eq!(origin.length, 5);
    let trace = trace_sendto("192.0.2.10:40000->198.51.100.20:53", b"HELLO")?;

    for length in [5, 4, 0] {
        let message = reconstruction
            .udp
            .first_mut()
            .ok_or("UDP message missing")?;
        message.origins.clear();
        if length > 0 {
            let mut partial = origin.clone();
            partial.length = length;
            message.origins.push(partial);
        }
        let correlations =
            correlate_trace_with_capture(&trace, &reconstruction, &case, Some(&source));
        let result = correlations.first().ok_or("correlation missing")?;
        assert_eq!(result.candidate_count, 1, "origin length {length}");
        if length == 5 {
            assert_eq!(result.status, TraceMatchStatus::ExactUniqueMatch);
            let range = result
                .captured_ranges
                .first()
                .ok_or("packet range missing")?;
            assert_eq!(
                (&range.source, range.packet, range.offset, range.length),
                (&source, 1, 42, 5)
            );
            assert_eq!(result.captured_ranges.len(), 1);
        } else {
            assert_eq!(
                result.status,
                TraceMatchStatus::CaptureProvenanceUnavailable,
                "origin length {length}"
            );
            assert!(result.captured_ranges.is_empty(), "origin length {length}");
        }
    }
    Ok(())
}

#[test]
fn tcp_gap_ambiguity() -> Result<(), Box<dyn Error>> {
    let mut frames = synthetic_tcp_frames(false)?;
    frames.push(tcp_frame(
        [192, 0, 2, 10],
        [198, 51, 100, 20],
        40_000,
        443,
        111,
        0x18,
        b"ELLO",
    )?);
    let (case, source) = case_for_frames("tcp-gap-ambiguity.pcap", &frames, 1)?;
    let mut reconstruction = reconstruct(&frames, &source)?;
    let stream = reconstruction
        .sessions
        .first_mut()
        .and_then(|session| session.directions.first_mut())
        .ok_or("TCP stream missing")?;
    assert_eq!(stream.runs().len(), 2);
    stream.origins.retain(|origin| origin.packet != 4);

    for (needle, status, count) in [
        (
            b"HELLO".as_slice(),
            TraceMatchStatus::CaptureProvenanceUnavailable,
            1,
        ),
        (b"ELLO".as_slice(), TraceMatchStatus::Ambiguous, 2),
    ] {
        let trace = parse_strace(&strace_tcp_bytes(IoDirection::OutOfProcess, 443, needle))?;
        let correlations =
            correlate_trace_with_capture(&trace, &reconstruction, &case, Some(&source));
        let result = correlations.first().ok_or("correlation missing")?;
        assert_eq!(result.status, status, "needle {needle:?}");
        assert_eq!(result.candidate_count, count, "needle {needle:?}");
        assert!(result.captured_ranges.is_empty(), "needle {needle:?}");
    }
    Ok(())
}

fn binary_bytes(bits: usize, length: usize) -> Vec<u8> {
    (0..length)
        .map(|offset| {
            if bits & (1 << offset) == 0 {
                b'A'
            } else {
                b'B'
            }
        })
        .collect()
}
