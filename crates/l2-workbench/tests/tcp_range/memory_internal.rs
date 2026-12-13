use super::{range_memory_bound, reserve_next};
use crate::tcp_range::{
    Observation, RangeReport, Segment, Span, SpanStatus, TcpRange, spans::Position,
};
use std::{error::Error, mem::size_of};

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn reserve_growth() {
    let mut values = Vec::<u8>::new();
    reserve_next(&mut values);
    let first = values.capacity();
    assert!(first >= 4);
    values.resize(first, 0);
    reserve_next(&mut values);
    assert!(values.capacity() >= first * 2);
}

fn segment(sequence: u32, flags: u8, payload: &[u8]) -> Segment<'_> {
    Segment {
        packet_index: 1,
        payload_frame_offset: 0,
        sequence,
        flags,
        payload,
    }
}

fn dense_range(length: usize) -> Result<TcpRange, Box<dyn Error>> {
    let payload = vec![b'x'; 4096];
    let mut range = TcpRange::new(100, length)?;
    range.admit_observations(length.div_ceil(payload.len()))?;
    let mut offset = 0;
    while offset < length {
        let size = (length - offset).min(payload.len());
        let sequence = 100_u32 + u32::try_from(offset)?;
        let bytes = payload.get(..size).ok_or("payload range")?;
        assert!(range.observe(segment(sequence, 0x10, bytes))?);
        offset += size;
    }
    Ok(range)
}

fn retained_bytes(report: &RangeReport) -> usize {
    let observations: usize = report
        .observations
        .iter()
        .map(|item| item.bytes.capacity())
        .sum();
    let span_bytes: usize = report
        .spans
        .iter()
        .filter_map(|span| span.bytes.as_ref())
        .map(Vec::capacity)
        .sum();
    report.observations.capacity() * size_of::<Observation>()
        + observations
        + report.spans.capacity() * size_of::<Span>()
        + span_bytes
}

#[test]
fn observation_growth() -> TestResult {
    let mut range = TcpRange::new(100, 1)?;
    range.admit_observations(513)?;
    let capacity = range.observations.capacity();
    for _ in 0..512 {
        assert!(range.observe(segment(99, 0x02, &[]))?);
    }
    assert!(range.observe(segment(100, 0x10, b"x"))?);
    assert_eq!(range.observations.capacity(), capacity);
    let live_bytes = capacity * size_of::<Observation>()
        + range.omitted_coverage.capacity() * size_of::<bool>()
        + 1;
    let bound =
        range_memory_bound(1, 1, range.observations.len()).ok_or("range bound overflowed")?;
    assert!(
        u64::try_from(live_bytes)? <= bound,
        "live={live_bytes}, bound={bound}"
    );
    assert!(!range.observe(segment(100, 0x10, b"x"))?);
    assert_eq!(range.observations.capacity(), capacity);
    Ok(())
}

#[test]
fn span_growth() -> TestResult {
    let length = crate::evidence::MAX_NODES / 16 + 1;
    let first = vec![b'a'; length];
    let second: Vec<_> = (0..length)
        .map(|index| if index % 2 == 0 { b'a' } else { b'b' })
        .collect();
    let mut range = TcpRange::new(100, length)?;
    range.admit_observations(2)?;
    assert!(range.observe(segment(100, 0x10, &first))?);
    assert!(range.observe(segment(100, 0x10, &second))?);
    let omitted_capacity = range.omitted_coverage.capacity();
    let report = range.finish();
    assert_eq!(report.omitted_bytes, 1);
    assert_eq!(report.spans.len(), length);
    assert_eq!(
        report.spans.last().map(|span| span.status),
        Some(SpanStatus::Omitted)
    );

    // Track the old allocation that coexists with the omitted suffix
    let mut previous_spans = Vec::<Span>::new();
    for _ in 0..length - 1 {
        reserve_next(&mut previous_spans);
        previous_spans.push(Span {
            offset: 0,
            length: 1,
            status: SpanStatus::Gap,
            omitted_observation: false,
            bytes: None,
        });
    }
    let simultaneous = length * size_of::<Position>()
        + omitted_capacity * size_of::<bool>()
        + retained_bytes(&report)
        + previous_spans.capacity() * size_of::<Span>();
    let bound = range_memory_bound(length, 2 * length, report.observations.len())
        .ok_or("range bound overflowed")?;
    assert!(
        u64::try_from(simultaneous)? <= bound,
        "live={simultaneous}, bound={bound}"
    );
    Ok(())
}

#[test]
fn span_value_growth() -> TestResult {
    let length = 5 * (1 << 18) + 1;
    let range = dense_range(length)?;
    let omitted_capacity = range.omitted_coverage.capacity();
    let report = range.finish();
    assert_eq!(report.observed_bytes, length);
    let mut previous = vec![b'x'];
    let mut peak_capacity = previous.capacity();
    for index in 1..length {
        let old_capacity = previous.capacity();
        reserve_next(&mut previous);
        let new_capacity = previous.capacity();
        let simultaneous = if new_capacity > old_capacity {
            old_capacity + new_capacity
        } else {
            new_capacity
        };
        peak_capacity = peak_capacity.max(simultaneous);
        previous.push(u8::try_from(index % 256)?);
    }
    let final_capacity = report
        .spans
        .first()
        .and_then(|span| span.bytes.as_ref())
        .map_or(0, Vec::capacity);
    let retained = length * size_of::<Position>()
        + omitted_capacity * size_of::<bool>()
        + retained_bytes(&report);
    let bound = range_memory_bound(length, length, report.observations.len())
        .ok_or("range bound overflowed")?;
    assert!(
        u64::try_from(retained)? <= bound,
        "live={retained}, bound={bound}"
    );
    let simultaneous = length * size_of::<Position>()
        + omitted_capacity * size_of::<bool>()
        + retained_bytes(&report)
        - final_capacity
        + peak_capacity;
    assert!(
        u64::try_from(simultaneous)? <= bound,
        "live={simultaneous}, bound={bound}"
    );
    Ok(())
}

#[test]
fn bound_overflow() {
    assert!(range_memory_bound(usize::MAX, usize::MAX, usize::MAX).is_none());
}

#[test]
fn peak_bound_excludes_runs() -> TestResult {
    let empty = range_memory_bound(0, 0, 0).ok_or("empty range bound overflowed")?;
    let one_byte = range_memory_bound(1, 1, 1).ok_or("range bound overflowed")?;
    // One position adds its maps, value growth allowance, and copied input byte
    let additional = size_of::<Position>() + size_of::<bool>() + 3 + 8 + 1;
    assert_eq!(one_byte, empty + u64::try_from(additional)?);
    Ok(())
}

#[test]
fn clipped_observation_copy() -> TestResult {
    for admitted in [false, true] {
        let mut range = TcpRange::new_with_limits(100, 3, 2, 3)?;
        if admitted {
            range.admit_observations(2)?;
        }
        assert!(range.observe(Segment {
            packet_index: 5,
            payload_frame_offset: 7,
            sequence: 98,
            flags: 0x10,
            payload: b"xxabczz",
        })?);
        assert!(range.observe(segment(103, 0x01, &[]))?);
        assert!(!range.observe(segment(100, 0x10, b"z"))?);

        let report = range.finish();
        assert_eq!(report.observations.len(), 2);
        let clipped = report
            .observations
            .first()
            .ok_or("clipped observation missing")?;
        assert_eq!(clipped.packet_index, 5);
        assert_eq!(clipped.payload_frame_offset, 9);
        assert_eq!(clipped.range_offset, 0);
        assert_eq!(clipped.bytes, b"abc");
        let empty = report
            .observations
            .get(1)
            .ok_or("empty observation missing")?;
        assert_eq!(empty.bytes.as_slice(), b"");
        assert_eq!(report.omitted_observations, 1);
        assert_eq!(report.omitted_bytes, 1);
    }
    Ok(())
}

fn compare_admitted(
    start: u32,
    length: usize,
    max_observations: usize,
    max_bytes: usize,
    segments: &[Segment<'_>],
) -> TestResult {
    let mut normal = TcpRange::new_with_limits(start, length, max_observations, max_bytes)?;
    let mut admitted = TcpRange::new_with_limits(start, length, max_observations, max_bytes)?;
    admitted.admit_observations(segments.len())?;
    for segment in segments {
        assert_eq!(normal.observe(*segment)?, admitted.observe(*segment)?);
    }
    let normal = serde_json::to_value(normal.finish())?;
    let admitted = serde_json::to_value(admitted.finish())?;
    assert_eq!(normal, admitted);
    Ok(())
}

#[test]
fn admitted_matches() -> TestResult {
    compare_admitted(
        100,
        12,
        10,
        64,
        &[
            segment(99, 0x02, b""),
            segment(98, 0x10, b"xxabcd"),
            segment(101, 0x10, b"bX"),
            segment(109, 0x10, b"z"),
        ],
    )?;
    compare_admitted(
        u32::MAX - 1,
        5,
        3,
        6,
        &[
            segment(0, 0x10, b"cde"),
            segment(u32::MAX - 2, 0x10, b"zab"),
        ],
    )?;
    compare_admitted(
        100,
        6,
        2,
        3,
        &[
            segment(100, 0x10, b"ab"),
            segment(102, 0x10, b"cd"),
            segment(104, 0x10, b"ef"),
            segment(200, 0x10, b"x"),
        ],
    )?;
    let length = crate::evidence::MAX_NODES / 16 + 2;
    let first = vec![b'a'; length];
    let second: Vec<_> = (0..length)
        .map(|index| if index % 2 == 0 { b'a' } else { b'b' })
        .collect();
    compare_admitted(
        100,
        length,
        2,
        2 * length,
        &[segment(100, 0x10, &first), segment(100, 0x10, &second)],
    )
}

#[test]
fn admission_once() -> TestResult {
    let mut range = TcpRange::new(100, 2)?;
    range.admit_observations(2)?;
    let capacity = range.observations.capacity();
    assert!(range.admit_observations(200).is_err());
    assert_eq!(range.observations.capacity(), capacity);
    assert!(range.observe(segment(100, 0x10, b"a"))?);
    assert!(range.observe(segment(101, 0x10, b"b"))?);
    assert!(range.finish().has_unique_coverage());

    let mut observed = TcpRange::new(100, 2)?;
    assert!(observed.observe(segment(100, 0x10, b"a"))?);
    assert!(observed.admit_observations(2).is_err());

    let mut omitted = TcpRange::new_with_limits(100, 2, 1, 1)?;
    assert!(!omitted.observe(segment(100, 0x10, b"ab"))?);
    assert!(omitted.admit_observations(2).is_err());

    let mut unavailable = TcpRange::new(100, 1)?;
    unavailable.mark_unavailable(100, 1);
    assert!(unavailable.admit_observations(1).is_err());

    let mut failed = TcpRange::new_with_limits(0, 1, usize::MAX, 1)?;
    assert!(failed.admit_observations(usize::MAX).is_err());
    failed.admit_observations(1)?;
    assert!(failed.observe(segment(0, 0x10, b"x"))?);
    Ok(())
}
