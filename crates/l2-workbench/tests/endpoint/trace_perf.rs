use super::{
    case_for_frames, reconstruct, strace_tcp_bytes, synthetic_capture, tcp_frame,
    tcp_handshake_frames, tcp_hello_trace,
};
use l2_workbench::{
    endpoint::{
        IoDirection, TraceCorrelation, TraceMatchStatus, TracePacketRange,
        correlate_trace_with_capture,
    },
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
fn trace_oracle_provenance() -> Result<(), Box<dyn Error>> {
    let fixture = small_fixture()?;
    let correlations = correlate(&fixture);
    validate("small", &fixture, &correlations)?;

    for field in ["source", "packet", "offset", "length", "syscall"] {
        let mut changed = correlations.clone();
        let correlation = changed.first_mut().ok_or("benchmark correlation missing")?;
        if field == "syscall" {
            correlation.trace_source_range.offset += 1;
        } else {
            let range = correlation
                .captured_ranges
                .first_mut()
                .ok_or("benchmark range missing")?;
            match field {
                "source" => range.source.push('x'),
                "packet" => range.packet += 1,
                "offset" => range.offset += 1,
                "length" => range.length += 1,
                _ => return Err("unknown provenance field".into()),
            }
        }
        assert!(
            validate("small", &fixture, &changed).is_err(),
            "wrong {field} accepted"
        );
    }
    Ok(())
}

#[test]
fn trace_oracle_pattern() -> Result<(), Box<dyn Error>> {
    let fixture = large_fixture("rotating")?;
    let mut correlations = correlate(&fixture);
    validate("rotating", &fixture, &correlations)?;
    let next_offset = correlations
        .get(1)
        .and_then(|correlation| correlation.captured_ranges.first())
        .ok_or("next pattern range missing")?
        .offset;
    correlations
        .first_mut()
        .and_then(|correlation| correlation.captured_ranges.first_mut())
        .ok_or("first pattern range missing")?
        .offset = next_offset;
    assert!(validate("rotating", &fixture, &correlations).is_err());
    Ok(())
}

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
    validate(&benchmark, &fixture, &expected)?;

    let started = Instant::now();
    let mut checksum = 0_u64;
    for _ in 0..iterations {
        let correlations = black_box(correlate(black_box(&fixture)));
        checksum = checksum.wrapping_add(
            correlations
                .iter()
                .fold(0_u64, |sum, item| sum.wrapping_add(item.candidate_count)),
        );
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

fn validate(
    name: &str,
    fixture: &Fixture,
    correlations: &[TraceCorrelation],
) -> Result<(), Box<dyn Error>> {
    let expected_len = match name {
        "small" => 1,
        "long_distinct" => LONG_EVENTS,
        "saturated" => SATURATION_FILL + EVENTS,
        _ => EVENTS,
    };
    if correlations.len() != expected_len {
        return Err("benchmark correlation count changed".into());
    }
    if fixture.trace.events.len() != expected_len {
        return Err("benchmark trace count changed".into());
    }
    for (index, (event, correlation)) in fixture.trace.events.iter().zip(correlations).enumerate() {
        let (status, pattern) = match name {
            "distinct" | "short_distinct" | "long_distinct" => {
                (TraceMatchStatus::BytesNotObserved, None)
            }
            "saturated" if index < SATURATION_FILL => (TraceMatchStatus::NoMatchingFlow, None),
            "small" => (TraceMatchStatus::ExactUniqueMatch, None),
            "adjacent" => (
                TraceMatchStatus::ExactUniqueMatch,
                Some(usize::from(index >= EVENTS / 2)),
            ),
            "alternating" => (TraceMatchStatus::ExactUniqueMatch, Some(index % 2)),
            "rotating" => (
                TraceMatchStatus::ExactUniqueMatch,
                Some(index % PATTERNS.len()),
            ),
            "saturated" => (TraceMatchStatus::ExactUniqueMatch, Some(0)),
            _ => return Err(format!("unknown trace benchmark case: {name}").into()),
        };
        let expected_ranges = if status == TraceMatchStatus::ExactUniqueMatch {
            // Three 54-byte handshake frames precede a 54-byte data header
            let (offset, length) = if let Some(pattern) = pattern {
                let bytes = PATTERNS.get(pattern).ok_or("benchmark pattern missing")?;
                (216 + 128 + pattern * 128, bytes.len())
            } else {
                (216, b"HELLO".len())
            };
            vec![TracePacketRange {
                source: fixture.source.clone(),
                packet: 4,
                offset: u64::try_from(offset)?,
                length: u64::try_from(length)?,
            }]
        } else {
            Vec::new()
        };
        let explanation = match status {
            TraceMatchStatus::ExactUniqueMatch => {
                "One complete byte string matched one direction of one nonambiguous captured flow"
            }
            TraceMatchStatus::BytesNotObserved => {
                "A flow matched the endpoint tuple, but the complete trace bytes were not observed in it"
            }
            TraceMatchStatus::NoMatchingFlow => {
                "No reconstructed flow matched the observed address, port, protocol, and direction"
            }
            _ => return Err(format!("unexpected trace benchmark status: {status:?}").into()),
        };
        if correlation.status != status
            || correlation.candidate_count
                != u64::from(status == TraceMatchStatus::ExactUniqueMatch)
            || correlation.trace_source_range != event.source_range
            || correlation.captured_ranges != expected_ranges
            || correlation.explanation != explanation
        {
            return Err(format!(
                "benchmark output {index} changed: expected status={status:?} syscall={:?} ranges={expected_ranges:?} explanation={explanation:?}; actual={correlation:?}",
                event.source_range
            )
            .into());
        }
    }
    Ok(())
}
