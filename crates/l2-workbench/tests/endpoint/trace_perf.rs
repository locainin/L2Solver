use super::{
    case_for_frames, reconstruct, strace_tcp_bytes, synthetic_capture, tcp_frame,
    tcp_handshake_frames, tcp_hello_trace,
};
use l2_workbench::{
    endpoint::{IoDirection, TraceCorrelation, TraceMatchStatus, correlate_trace_with_capture},
    evidence::Case,
    reconstruction::ReconstructionReport,
};
use std::{error::Error, hint::black_box, time::Instant};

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
#[ignore = "manual performance contract"]
fn trace_perf() -> Result<(), Box<dyn Error>> {
    let benchmark = std::env::var("L2_TRACE_BENCH_CASE").unwrap_or_else(|_| "small".to_owned());
    let iterations = std::env::var("L2_TRACE_BENCH_ITERS")
        .ok()
        .map(|value| value.parse::<usize>())
        .transpose()?
        .unwrap_or(1);
    if iterations == 0 {
        return Err("benchmark requires at least one iteration".into());
    }
    let fixture = fixture(&benchmark)?;
    let expected = correlate(&fixture);
    validate(&benchmark, &expected)?;

    let started = Instant::now();
    let mut checksum = 0_u64;
    for _ in 0..iterations {
        let correlations = black_box(correlate(black_box(&fixture)));
        checksum ^= correlations
            .iter()
            .fold(0_u64, |sum, item| sum.wrapping_add(item.candidate_count));
        black_box(correlations);
    }
    let elapsed = started.elapsed();
    println!(
        "case={benchmark} iterations={iterations} events={} checksum={checksum} correlation_ns={}",
        fixture.trace.events.len(),
        elapsed.as_nanos()
    );
    Ok(())
}

struct Fixture {
    case: Case,
    reconstruction: ReconstructionReport,
    source: String,
    trace: l2_workbench::endpoint::TraceIoReport,
}

fn fixture(name: &str) -> Result<Fixture, Box<dyn Error>> {
    match name {
        "small" => small_fixture(),
        "short_distinct" => short_distinct_fixture(),
        "long_distinct" => long_distinct_fixture(),
        "saturated" => saturated_fixture(),
        _ => large_fixture(name),
    }
}

fn large_fixture(name: &str) -> Result<Fixture, Box<dyn Error>> {
    let (case, reconstruction, source) = large_capture()?;
    let mut trace_bytes = Vec::new();
    for index in 0..EVENTS {
        let payload = match name {
            "adjacent" if index < EVENTS / 2 => PATTERNS[0].to_vec(),
            "adjacent" => PATTERNS[1].to_vec(),
            "alternating" => PATTERNS
                .get(index % 2)
                .ok_or("alternating pattern missing")?
                .to_vec(),
            "rotating" => PATTERNS
                .get(index % PATTERNS.len())
                .ok_or("rotating pattern missing")?
                .to_vec(),
            "distinct" => distinct_pattern(index),
            _ => return Err(format!("unknown trace benchmark case: {name}").into()),
        };
        trace_bytes.extend_from_slice(&strace_tcp_bytes(IoDirection::OutOfProcess, 443, &payload));
    }
    Ok(Fixture {
        case,
        reconstruction,
        source,
        trace: l2_workbench::endpoint::parse_strace(&trace_bytes)?,
    })
}

fn short_distinct_fixture() -> Result<Fixture, Box<dyn Error>> {
    let mut fixture = small_fixture()?;
    let template = fixture
        .trace
        .events
        .first()
        .ok_or("benchmark event missing")?
        .clone();
    fixture.trace.events = (0..EVENTS)
        .map(|index| {
            let mut event = template.clone();
            event.bytes = distinct_pattern(index);
            event.return_value = Some(i64::try_from(event.bytes.len())?);
            event.source_range.offset = u64::try_from(index)?;
            Ok(event)
        })
        .collect::<Result<_, Box<dyn Error>>>()?;
    Ok(fixture)
}

fn long_distinct_fixture() -> Result<Fixture, Box<dyn Error>> {
    let mut fixture = small_fixture()?;
    let template = fixture
        .trace
        .events
        .first()
        .ok_or("benchmark event missing")?
        .clone();
    fixture.trace.events = (0..LONG_EVENTS)
        .map(|index| {
            let mut event = template.clone();
            // Keep the old one-byte tag equal while moving the mismatch near the end
            event.bytes = vec![0xf0; LONG_EVENT_BYTES];
            *event
                .bytes
                .get_mut(LONG_EVENT_BYTES - 2)
                .ok_or("benchmark mismatch byte missing")? = u8::try_from(index)?;
            event.return_value = Some(i64::try_from(LONG_EVENT_BYTES)?);
            event.source_range.offset = u64::try_from(index)?;
            Ok(event)
        })
        .collect::<Result<_, Box<dyn Error>>>()?;
    Ok(fixture)
}

fn saturated_fixture() -> Result<Fixture, Box<dyn Error>> {
    let (case, reconstruction, source) = large_capture()?;
    let mut trace = l2_workbench::endpoint::parse_strace(&strace_tcp_bytes(
        IoDirection::OutOfProcess,
        443,
        PATTERNS[0],
    ))?;
    let template = trace
        .events
        .first()
        .ok_or("benchmark event missing")?
        .clone();
    let mut events = Vec::with_capacity(SATURATION_FILL + EVENTS);
    for index in 0..SATURATION_FILL {
        let mut event = template.clone();
        event
            .socket
            .as_mut()
            .ok_or("benchmark socket missing")?
            .local
            .port = u16::try_from(index + 1)?;
        event.source_range.offset = u64::try_from(index)?;
        events.push(event);
    }
    for index in 0..EVENTS {
        let mut event = template.clone();
        event.source_range.offset = u64::try_from(SATURATION_FILL + index)?;
        events.push(event);
    }
    trace.events = events;
    Ok(Fixture {
        case,
        reconstruction,
        source,
        trace,
    })
}

fn small_fixture() -> Result<Fixture, Box<dyn Error>> {
    let (case, reconstruction) = synthetic_capture(false)?;
    let source = reconstruction
        .source_id
        .clone()
        .ok_or("benchmark source missing")?;
    Ok(Fixture {
        case,
        reconstruction,
        source,
        trace: tcp_hello_trace()?,
    })
}

fn large_capture() -> Result<(Case, ReconstructionReport, String), Box<dyn Error>> {
    let mut frames = tcp_handshake_frames()?;
    let mut sequence = 101_u32;
    for segment in 0..SEGMENTS {
        let mut payload = vec![0x55; SEGMENT_BYTES];
        if segment == 0 {
            for (index, pattern) in PATTERNS.iter().enumerate() {
                let start = 128 + index * 128;
                payload
                    .get_mut(start..start + pattern.len())
                    .ok_or("pattern range missing")?
                    .copy_from_slice(pattern);
            }
        }
        frames.push(tcp_frame(
            [192, 0, 2, 10],
            [198, 51, 100, 20],
            40_000,
            443,
            sequence,
            0x18,
            &payload,
        )?);
        sequence = sequence
            .checked_add(u32::try_from(payload.len())?)
            .ok_or("benchmark sequence overflow")?;
    }
    let (case, source) = case_for_frames("trace-benchmark.pcap", &frames, 1)?;
    let reconstruction = reconstruct(&frames, &source)?;
    Ok((case, reconstruction, source))
}

fn distinct_pattern(index: usize) -> Vec<u8> {
    let mut pattern = vec![0xf0; PATTERNS[0].len()];
    let encoded = index.to_be_bytes();
    let start = pattern.len() - encoded.len();
    if let Some(destination) = pattern.get_mut(start..) {
        destination.copy_from_slice(&encoded);
    }
    pattern
}

fn correlate(fixture: &Fixture) -> Vec<TraceCorrelation> {
    correlate_trace_with_capture(
        &fixture.trace,
        &fixture.reconstruction,
        &fixture.case,
        Some(&fixture.source),
    )
}

fn validate(name: &str, correlations: &[TraceCorrelation]) -> Result<(), Box<dyn Error>> {
    let expected_len = match name {
        "small" => 1,
        "long_distinct" => LONG_EVENTS,
        "saturated" => SATURATION_FILL + EVENTS,
        _ => EVENTS,
    };
    if correlations.len() != expected_len {
        return Err("benchmark correlation count changed".into());
    }
    if let Some((index, correlation, status, count, ranges)) = correlations
        .iter()
        .enumerate()
        .find_map(|(index, correlation)| {
            let expected = match name {
                "distinct" | "short_distinct" | "long_distinct" => {
                    (TraceMatchStatus::BytesNotObserved, 0, 0)
                }
                "saturated" if index < SATURATION_FILL => (TraceMatchStatus::NoMatchingFlow, 0, 0),
                _ => (TraceMatchStatus::ExactUniqueMatch, 1, 1),
            };
            (correlation.status != expected.0
                || correlation.candidate_count != expected.1
                || correlation.captured_ranges.len() != expected.2)
                .then_some((index, correlation, expected.0, expected.1, expected.2))
        })
    {
        return Err(format!(
            "benchmark output {index} changed: expected={status:?}/{count}/{ranges} actual={:?}/{}/{}",
            correlation.status,
            correlation.candidate_count,
            correlation.captured_ranges.len()
        )
        .into());
    }
    Ok(())
}
