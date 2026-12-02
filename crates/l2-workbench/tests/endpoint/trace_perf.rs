use super::{
    case_for_frames, reconstruct, strace_tcp_bytes, synthetic_capture, tcp_frame, tcp_hello_trace,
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
const FIRST_PATTERN: &[u8] = b"TRACE-PATTERN-01";
const SECOND_PATTERN: &[u8] = b"TRACE-PATTERN-02";

#[test]
#[ignore = "manual performance contract"]
fn trace_perf() -> Result<(), Box<dyn Error>> {
    let benchmark = std::env::var("L2_TRACE_BENCH_CASE").unwrap_or_else(|_| "small".to_owned());
    let iterations = std::env::var("L2_TRACE_BENCH_ITERS")
        .ok()
        .map(|value| value.parse::<usize>())
        .transpose()?
        .unwrap_or(1);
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
    if name == "small" {
        let (case, reconstruction) = synthetic_capture(false)?;
        let source = reconstruction
            .source_id
            .clone()
            .ok_or("benchmark source missing")?;
        return Ok(Fixture {
            case,
            reconstruction,
            source,
            trace: tcp_hello_trace()?,
        });
    }

    let (case, reconstruction, source) = large_capture()?;
    let mut trace_bytes = Vec::new();
    for index in 0..EVENTS {
        let payload = match name {
            "adjacent" if index < EVENTS / 2 => FIRST_PATTERN.to_vec(),
            "alternating" if index % 2 == 0 => FIRST_PATTERN.to_vec(),
            "adjacent" | "alternating" => SECOND_PATTERN.to_vec(),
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

fn large_capture() -> Result<(Case, ReconstructionReport, String), Box<dyn Error>> {
    let mut frames = vec![
        tcp_frame(
            [192, 0, 2, 10],
            [198, 51, 100, 20],
            40_000,
            443,
            100,
            0x02,
            b"",
        )?,
        tcp_frame(
            [198, 51, 100, 20],
            [192, 0, 2, 10],
            443,
            40_000,
            500,
            0x12,
            b"",
        )?,
        tcp_frame(
            [192, 0, 2, 10],
            [198, 51, 100, 20],
            40_000,
            443,
            101,
            0x10,
            b"",
        )?,
    ];
    let mut sequence = 101_u32;
    for segment in 0..SEGMENTS {
        let mut payload = vec![0x55; SEGMENT_BYTES];
        if segment == 0 {
            payload
                .get_mut(128..128 + FIRST_PATTERN.len())
                .ok_or("first pattern range missing")?
                .copy_from_slice(FIRST_PATTERN);
            payload
                .get_mut(512..512 + SECOND_PATTERN.len())
                .ok_or("second pattern range missing")?
                .copy_from_slice(SECOND_PATTERN);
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
    let mut pattern = vec![0xf0; FIRST_PATTERN.len()];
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
    let expected_len = if name == "small" { 1 } else { EVENTS };
    if correlations.len() != expected_len {
        return Err("benchmark correlation count changed".into());
    }
    let (status, count, ranges) = if name == "distinct" {
        (TraceMatchStatus::BytesNotObserved, 0, 0)
    } else {
        (TraceMatchStatus::ExactUniqueMatch, 1, 1)
    };
    if let Some(correlation) = correlations.iter().find(|correlation| {
        correlation.status != status
            || correlation.candidate_count != count
            || correlation.captured_ranges.len() != ranges
    }) {
        return Err(format!(
            "benchmark output changed: status={:?} count={} ranges={}",
            correlation.status,
            correlation.candidate_count,
            correlation.captured_ranges.len()
        )
        .into());
    }
    Ok(())
}
