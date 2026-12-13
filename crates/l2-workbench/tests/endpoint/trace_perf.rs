use super::{
    client_tcp, frames_case, strace_tcp_bytes, support::TestResult, synthetic_capture,
    tcp_handshake_frames, tcp_hello_trace,
};
use l2_workbench::{
    endpoint::{
        IoDirection, TraceCorrelation, TraceIoReport, TraceMatchStatus as S, TracePacketRange,
        correlate_trace_with_capture, parse_strace,
    },
    evidence::Case,
    reconstruction::ReconstructionReport,
};
use std::{hint::black_box, time::Instant};

const SEGMENT_BYTES: usize = 60_000;
const SEGMENTS: usize = 64;
const EVENTS: usize = 512;
const SATURATION_FILL: usize = 4096;
const LONG_EVENTS: usize = 64;
const LONG_EVENT_BYTES: usize = 240_000;
const PATTERNS: [&[u8]; 4] = [
    b"TRACE-PATTERN-01",
    b"TRACE-PATTERN-02",
    b"TRACE-PATTERN-03",
    b"TRACE-PATTERN-04",
];

#[test]
fn trace_oracle_provenance() -> TestResult {
    let fix = small_fixture()?;
    let corrs = correlate(&fix);
    validate("small", &fix, &corrs)?;
    for field in ["source", "packet", "offset", "length", "syscall"] {
        let mut changed = corrs.clone();
        let c = changed.first_mut().ok_or("benchmark correlation missing")?;
        if field == "syscall" {
            c.trace_source_range.offset += 1;
        } else {
            let r = c
                .captured_ranges
                .first_mut()
                .ok_or("benchmark range missing")?;
            match field {
                "source" => r.source.push('x'),
                "packet" => r.packet += 1,
                "offset" => r.offset += 1,
                "length" => r.length += 1,
                _ => return Err("unknown provenance field".into()),
            }
        }
        assert!(
            validate("small", &fix, &changed).is_err(),
            "wrong {field} accepted"
        );
    }
    Ok(())
}

#[test]
fn trace_oracle_pattern() -> TestResult {
    let fix = large_fixture("rotating")?;
    let mut corrs = correlate(&fix);
    validate("rotating", &fix, &corrs)?;
    let next_off = corrs
        .get(1)
        .and_then(|c| c.captured_ranges.first())
        .ok_or("next range")?
        .offset;
    corrs
        .first_mut()
        .and_then(|c| c.captured_ranges.first_mut())
        .ok_or("first range")?
        .offset = next_off;
    assert!(validate("rotating", &fix, &corrs).is_err());
    Ok(())
}

#[test]
#[ignore = "manual performance contract"]
fn trace_perf() -> TestResult {
    let bench = std::env::var("L2_TRACE_BENCH_CASE").unwrap_or_else(|_| "small".to_owned());
    let iters = std::env::var("L2_TRACE_BENCH_ITERS")
        .ok()
        .map(|v| v.parse::<usize>())
        .transpose()?
        .unwrap_or(1);
    if iters == 0 {
        return Err("benchmark requires at least one iteration".into());
    }
    let fix = fixture(&bench)?;
    validate(&bench, &fix, &correlate(&fix))?;
    let started = Instant::now();
    let mut checksum = 0_u64;
    for _ in 0..iters {
        let corrs = black_box(correlate(black_box(&fix)));
        checksum = checksum.wrapping_add(
            corrs
                .iter()
                .fold(0_u64, |s, i| s.wrapping_add(i.candidate_count)),
        );
        black_box(corrs);
    }
    let ns = started.elapsed().as_nanos();
    println!(
        "case={bench} iterations={iters} events={} checksum={checksum} correlation_ns={ns}",
        fix.3.events.len()
    );
    Ok(())
}

struct Fixture(Case, ReconstructionReport, String, TraceIoReport);

fn fixture(name: &str) -> TestResult<Fixture> {
    match name {
        "small" => small_fixture(),
        "short_distinct" => derived_small(EVENTS, |i| Ok(distinct_pattern(i))),
        "long_distinct" => derived_small(LONG_EVENTS, |i| {
            // Keep the old one-byte tag equal while moving the mismatch near the end
            let mut b = vec![0xf0; LONG_EVENT_BYTES];
            *b.get_mut(LONG_EVENT_BYTES - 2)
                .ok_or("mismatch byte missing")? = u8::try_from(i)?;
            Ok(b)
        }),
        "saturated" => saturated_fixture(),
        _ => large_fixture(name),
    }
}

fn derived_small(count: usize, make: impl Fn(usize) -> TestResult<Vec<u8>>) -> TestResult<Fixture> {
    let mut fix = small_fixture()?;
    let tpl = fix.3.events.first().ok_or("event missing")?.clone();
    fix.3.events = (0..count)
        .map(|i| {
            let mut ev = tpl.clone();
            ev.bytes = make(i)?;
            ev.return_value = Some(i64::try_from(ev.bytes.len())?);
            ev.source_range.offset = u64::try_from(i)?;
            Ok(ev)
        })
        .collect::<TestResult<Vec<_>>>()?;
    Ok(fix)
}

fn large_fixture(name: &str) -> TestResult<Fixture> {
    let (case, rec, src) = large_capture()?;
    let mut buf = Vec::new();
    for i in 0..EVENTS {
        let payload = match name {
            "adjacent" => PATTERNS
                .get(usize::from(i >= EVENTS / 2))
                .ok_or("pat")?
                .to_vec(),
            "alternating" => PATTERNS.get(i % 2).ok_or("pat")?.to_vec(),
            "rotating" => PATTERNS.get(i % PATTERNS.len()).ok_or("pat")?.to_vec(),
            "distinct" => distinct_pattern(i),
            _ => return Err(format!("unknown trace benchmark case: {name}").into()),
        };
        buf.extend_from_slice(&strace_tcp_bytes(IoDirection::OutOfProcess, 443, &payload));
    }
    Ok(Fixture(case, rec, src, parse_strace(&buf)?))
}

fn saturated_fixture() -> TestResult<Fixture> {
    let (case, rec, src) = large_capture()?;
    let mut trace = parse_strace(&strace_tcp_bytes(
        IoDirection::OutOfProcess,
        443,
        PATTERNS[0],
    ))?;
    let tpl = trace.events.first().ok_or("event missing")?.clone();
    let mut events = Vec::with_capacity(SATURATION_FILL + EVENTS);
    for i in 0..SATURATION_FILL + EVENTS {
        let mut ev = tpl.clone();
        if i < SATURATION_FILL {
            ev.socket.as_mut().ok_or("socket missing")?.local.port = u16::try_from(i + 1)?;
        }
        ev.source_range.offset = u64::try_from(i)?;
        events.push(ev);
    }
    trace.events = events;
    Ok(Fixture(case, rec, src, trace))
}

fn small_fixture() -> TestResult<Fixture> {
    let (case, rec) = synthetic_capture(false)?;
    let src = rec.source_id.clone().ok_or("benchmark source missing")?;
    Ok(Fixture(case, rec, src, tcp_hello_trace()?))
}

fn large_capture() -> TestResult<(Case, ReconstructionReport, String)> {
    let mut frames = tcp_handshake_frames()?;
    let mut seq = 101_u32;
    for seg in 0..SEGMENTS {
        let mut payload = vec![0x55; SEGMENT_BYTES];
        if seg == 0 {
            for (i, pat) in PATTERNS.iter().enumerate() {
                let s = 128 + i * 128;
                payload
                    .get_mut(s..s + pat.len())
                    .ok_or("pattern range")?
                    .copy_from_slice(pat);
            }
        }
        frames.push(client_tcp(seq, 0x18, &payload)?);
        seq = seq
            .checked_add(u32::try_from(payload.len())?)
            .ok_or("seq overflow")?;
    }
    frames_case("trace-benchmark.pcap", &frames, 1)
}

fn distinct_pattern(index: usize) -> Vec<u8> {
    let mut pat = vec![0xf0; PATTERNS[0].len()];
    let enc = index.to_be_bytes();
    let start = pat.len() - enc.len();
    if let Some(dst) = pat.get_mut(start..) {
        dst.copy_from_slice(&enc);
    }
    pat
}

fn correlate(fix: &Fixture) -> Vec<TraceCorrelation> {
    correlate_trace_with_capture(&fix.3, &fix.1, &fix.0, Some(&fix.2))
}

fn expected_status(name: &str, i: usize) -> TestResult<(S, Option<usize>)> {
    Ok(match name {
        "distinct" | "short_distinct" | "long_distinct" => (S::BytesNotObserved, None),
        "saturated" if i < SATURATION_FILL => (S::NoMatchingFlow, None),
        "small" => (S::ExactUniqueMatch, None),
        "adjacent" => (S::ExactUniqueMatch, Some(usize::from(i >= EVENTS / 2))),
        "alternating" => (S::ExactUniqueMatch, Some(i % 2)),
        "rotating" => (S::ExactUniqueMatch, Some(i % PATTERNS.len())),
        "saturated" => (S::ExactUniqueMatch, Some(0)),
        _ => return Err(format!("unknown trace benchmark case: {name}").into()),
    })
}

fn validate(name: &str, fix: &Fixture, corrs: &[TraceCorrelation]) -> TestResult {
    let expected_len = match name {
        "small" => 1,
        "long_distinct" => LONG_EVENTS,
        "saturated" => SATURATION_FILL + EVENTS,
        _ => EVENTS,
    };
    if corrs.len() != expected_len || fix.3.events.len() != expected_len {
        return Err("benchmark event or correlation count changed".into());
    }
    for (i, (ev, c)) in fix.3.events.iter().zip(corrs).enumerate() {
        let (status, pat) = expected_status(name, i)?;
        let ranges = if status == S::ExactUniqueMatch {
            // Three 54-byte handshake frames precede a 54-byte data header
            let (off, len) = match pat {
                Some(p) => (216 + 128 + p * 128, PATTERNS.get(p).ok_or("pat")?.len()),
                None => (216, 5),
            };
            let (offset, length) = (u64::try_from(off)?, u64::try_from(len)?);
            vec![TracePacketRange {
                source: fix.2.clone(),
                packet: 4,
                offset,
                length,
            }]
        } else {
            Vec::new()
        };
        let explanation = match status {
            S::ExactUniqueMatch => {
                "One complete byte string matched one direction of one nonambiguous captured flow"
            }
            S::BytesNotObserved => {
                "A flow matched the endpoint tuple, but the complete trace bytes were not observed in it"
            }
            S::NoMatchingFlow => {
                "No reconstructed flow matched the observed address, port, protocol, and direction"
            }
            _ => return Err(format!("unexpected trace benchmark status: {status:?}").into()),
        };
        if c.status != status
            || c.candidate_count != u64::from(status == S::ExactUniqueMatch)
            || c.trace_source_range != ev.source_range
            || c.captured_ranges != ranges
            || c.explanation != explanation
        {
            return Err(format!("benchmark output {i} changed: actual={c:?}").into());
        }
    }
    Ok(())
}
