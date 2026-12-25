use crate::support::TestResult;
use l2_workbench::tcp_range::{
    MAX_OBSERVATIONS, MAX_RANGE_BYTES, MAX_RETAINED_BYTES, MAX_SEGMENT_BYTES, Segment, SpanStatus,
    TcpRange,
};

const fn segment(sequence: u32, flags: u8, payload: &[u8]) -> Segment<'_> {
    Segment {
        packet_index: 1,
        payload_frame_offset: 54,
        sequence,
        flags,
        payload,
    }
}

#[test]
fn reordered_and_identical_overlap_segments_recover_range() -> TestResult {
    let mut range = TcpRange::new(100, 6)?;
    assert!(range.observe(segment(103, 0x10, b"def"))?);
    assert!(range.observe(segment(100, 0x10, b"abc"))?);
    let report = range.finish();
    assert_eq!(
        (
            report.observed_bytes,
            report.missing_bytes,
            report.conflicting_bytes,
            report.spans.len()
        ),
        (6, 0, 0, 1)
    );
    assert!(report.has_unique_coverage());
    assert_eq!(
        report
            .spans
            .first()
            .map(|span| (span.status, span.bytes.as_deref())),
        Some((SpanStatus::Observed, Some(b"abcdef".as_slice())))
    );

    let mut overlap = TcpRange::new(10, 4)?;
    overlap.observe(segment(10, 0x10, b"abcd"))?;
    overlap.observe(Segment {
        packet_index: 2,
        ..segment(11, 0x10, b"bc")
    })?;
    let report = overlap.finish();
    assert_eq!(
        (report.observations.len(), report.conflicting_bytes),
        (2, 0)
    );
    assert!(report.has_unique_coverage());
    Ok(())
}

#[test]
fn conflicting_overlap_has_no_winner() -> TestResult {
    let mut range = TcpRange::new(10, 4)?;
    range.observe(segment(10, 0x10, b"abcd"))?;
    range.observe(Segment {
        packet_index: 2,
        ..segment(11, 0x10, b"XY")
    })?;
    let report = range.finish();
    assert_eq!((report.conflicting_bytes, report.observed_bytes), (2, 2));
    assert!(!report.has_unique_coverage());
    let conflict = report.spans.get(1).ok_or("missing conflicting span")?;
    assert_eq!(
        (conflict.offset, conflict.length, conflict.status),
        (1, 2, SpanStatus::Conflict)
    );
    assert!(conflict.bytes.is_none());
    assert_eq!(
        report.observations.get(1).map(|o| o.bytes.as_slice()),
        Some(b"XY".as_slice())
    );
    Ok(())
}

#[test]
fn gaps_syn_and_sequence_wrap_positions() -> TestResult {
    // FIN position creates trailing gap
    let mut fin = TcpRange::new(20, 5)?;
    fin.observe(segment(21, 0x11, b"ab"))?;
    let report = fin.finish();
    assert_eq!((report.missing_bytes, report.spans.len()), (3, 3));
    assert_eq!(
        report.spans.first().map(|s| (s.status, s.length)),
        Some((SpanStatus::Gap, 1))
    );
    assert_eq!(
        report.spans.last().map(|s| (s.status, s.length)),
        Some((SpanStatus::Gap, 2))
    );
    assert!(!report.has_unique_coverage());

    // SYN consumes sequence space
    let mut syn = TcpRange::new(101, 3)?;
    syn.observe(segment(100, 0x02, b"abc"))?;
    let report = syn.finish();
    assert!(report.has_unique_coverage());
    assert_eq!(report.observations.first().map(|o| o.range_offset), Some(0));

    // Segments crossing 32-bit sequence wrap
    let mut wrap = TcpRange::new(u32::MAX - 1, 5)?;
    wrap.observe(segment(0, 0x10, b"cde"))?;
    wrap.observe(segment(u32::MAX - 2, 0x10, b"zab"))?;
    let report = wrap.finish();
    assert!(report.has_unique_coverage());
    assert_eq!(
        report.spans.first().and_then(|s| s.bytes.as_deref()),
        Some(b"abcde".as_slice())
    );
    let clipped = report.observations.get(1).ok_or("missing clipped obs")?;
    assert_eq!(
        (clipped.payload_frame_offset, clipped.bytes.as_slice()),
        (55, b"ab".as_slice())
    );
    Ok(())
}

#[test]
fn segments_clip_to_range_boundaries() -> TestResult {
    type ClipCase<'a> = (
        u32,
        usize,
        u32,
        &'a [u8],
        &'a [u8],
        usize,
        usize,
        usize,
        usize,
    );
    let cases: [ClipCase<'_>; 3] = [
        // Both ends clipped
        (102, 3, 100, b"xxabczz", b"abc", 0, 56, 3, 0),
        // Left clipped with trailing gap
        (100, 4, 98, b"xxabc", b"abc", 0, 56, 3, 1),
        // Right clipped with leading gap
        (100, 4, 102, b"abcdef", b"ab", 2, 54, 2, 2),
    ];
    for (start, len, seq, payload, expected, range_off, frame_off, observed, missing) in cases {
        let mut range = TcpRange::new(start, len)?;
        range.observe(segment(seq, 0x10, payload))?;
        let report = range.finish();
        let obs = report.observations.first().ok_or("missing observation")?;
        assert_eq!(
            (
                obs.bytes.as_slice(),
                obs.range_offset,
                obs.payload_frame_offset
            ),
            (expected, range_off, frame_off)
        );
        assert_eq!(
            (report.observed_bytes, report.missing_bytes),
            (observed, missing)
        );
        assert_eq!(report.has_unique_coverage(), missing == 0);
    }
    Ok(())
}

#[test]
fn outside_segments_and_control_flags_without_payload() -> TestResult {
    let mut outside = TcpRange::new(100, 3)?;
    for sequence in [0, 97, 103, 1_u32 << 31, u32::MAX] {
        assert!(!outside.observe(segment(sequence, 0x10, b"abc"))?);
    }
    let report = outside.finish();
    assert!(report.observations.is_empty());
    assert_eq!(report.omitted_observations, 0);

    let mut ctrl = TcpRange::new(0, 1)?;
    for flags in [0x02, 0x01, 0x04] {
        assert!(ctrl.observe(segment(999, flags, &[]))?);
    }
    assert!(!ctrl.observe(segment(999, 0x10, &[]))?);
    let report = ctrl.finish();
    assert_eq!((report.observations.len(), report.missing_bytes), (3, 1));
    assert!(report.observations.iter().all(|o| o.bytes.is_empty()));
    Ok(())
}

#[test]
fn observation_and_retention_budgets() -> TestResult {
    // Default observation limit marks coverage incomplete
    let mut range = TcpRange::new(100, 1)?;
    for _ in 0..MAX_OBSERVATIONS {
        assert!(range.observe(segment(100, 0x10, b"a"))?);
    }
    assert!(!range.observe(segment(100, 0x10, b"X"))?);
    let report = range.finish();
    assert_eq!(
        (
            report.observations.len(),
            report.omitted_observations,
            report.observed_bytes,
            report.omitted_bytes
        ),
        (MAX_OBSERVATIONS, 1, 1, 1)
    );
    assert!(report.spans.first().is_some_and(|s| s.omitted_observation));
    assert!(!report.has_unique_coverage());

    // Custom budget allows configured observations
    let mut custom = TcpRange::new_with_limits(100, 1, 2, 2)?;
    assert!(custom.observe(segment(100, 0x10, b"a"))?);
    assert!(custom.observe(Segment {
        packet_index: 2,
        ..segment(100, 0x10, b"a")
    })?);
    let report = custom.finish();
    assert_eq!(
        (
            report.observations.len(),
            report.omitted_observations,
            report.observed_bytes
        ),
        (2, 0, 1)
    );

    // Omitted range freezes retention across subsequent offsets
    let mut frozen = TcpRange::new(100, 3)?;
    for _ in 0..MAX_OBSERVATIONS {
        frozen.observe(segment(100, 0x10, b"a"))?;
    }
    frozen.observe(segment(101, 0x10, b"b"))?;
    frozen.observe(segment(102, 0x10, b"c"))?;
    let report = frozen.finish();
    assert_eq!(
        (
            report.omitted_observations,
            report.omitted_bytes,
            report.missing_bytes,
            report.observations.len()
        ),
        (2, 2, 2, MAX_OBSERVATIONS)
    );
    let gap = report.spans.last().ok_or("missing gap")?;
    assert_eq!(
        (gap.offset, gap.length, gap.omitted_observation),
        (1, 2, true)
    );

    // Shared retained byte budget for full and clipped retransmissions
    let bytes = vec![0x41; 65_535];
    for (start, expected_missing) in [(0_u32, 0_usize), (32_768, 32_768)] {
        let overlap = bytes.len() - expected_missing;
        let allowed = MAX_RETAINED_BYTES / overlap;
        let mut retained = TcpRange::new(start, bytes.len())?;
        for _ in 0..allowed {
            assert!(retained.observe(segment(0, 0x10, &bytes))?);
        }
        assert!(!retained.observe(segment(0, 0x10, &bytes))?);
        let report = retained.finish();
        assert_eq!(
            (
                report.observations.len(),
                report.observed_bytes,
                report.missing_bytes,
                report.omitted_observations
            ),
            (allowed, overlap, expected_missing, 1)
        );
        assert!(!report.has_unique_coverage());
    }
    Ok(())
}

#[test]
fn range_validation_large_lengths_and_error_order() -> TestResult {
    assert!(TcpRange::new(0, 0).is_err());
    assert!(TcpRange::new(0, MAX_RANGE_BYTES + 1).is_err());
    let mut range = TcpRange::new(0, 1)?;
    assert!(range.observe(segment(0, 0x10, &vec![0; 65_536])).is_err());
    assert!(
        range
            .observe(Segment {
                payload_frame_offset: usize::MAX,
                ..segment(0, 0x10, b"ab")
            })
            .is_err()
    );

    let mut large = TcpRange::new(100, 100_000)?;
    large.observe(segment(90_100, 0x10, b"end"))?;
    let report = large.finish();
    assert_eq!((report.observed_bytes, report.missing_bytes), (3, 99_997));
    assert_eq!(
        report.observations.first().map(|v| v.range_offset),
        Some(90_000)
    );

    // Error checks run before budget exhaustion
    let mut ordered = TcpRange::new_with_limits(100, 1, 1, 1)?;
    assert!(ordered.observe(segment(100, 0x10, b"a"))?);
    assert!(
        ordered
            .observe(segment(100, 0x10, &vec![0; 65_536]))
            .is_err()
    );
    assert!(
        ordered
            .observe(Segment {
                payload_frame_offset: usize::MAX,
                ..segment(100, 0x10, b"a")
            })
            .is_err()
    );
    assert!(!ordered.observe(segment(200, 0x10, b"a"))?);
    assert!(!ordered.observe(segment(100, 0x10, b"b"))?);
    let report = ordered.finish();
    assert_eq!(
        (
            report.omitted_observations,
            report.omitted_bytes,
            report.observed_bytes
        ),
        (1, 1, 1)
    );
    Ok(())
}

#[test]
fn alternating_conflicts_bound_spans() -> TestResult {
    let length = 32_768;
    let base = vec![b'a'; length];
    let conflict: Vec<_> = (0..length)
        .map(|index| if index % 2 == 0 { b'a' } else { b'x' })
        .collect();
    let mut range = TcpRange::new(0, length)?;
    range.observe(segment(0, 0x10, &base))?;
    range.observe(segment(0, 0x10, &conflict))?;
    let report = range.finish();
    assert_eq!(report.conflicting_bytes, length / 2);
    let detail_limit = l2_workbench::evidence::MAX_NODES / 16;
    assert_eq!(report.spans.len(), detail_limit + 1);
    assert_eq!(report.omitted_bytes, length - detail_limit);
    assert!(!report.has_unique_coverage());
    let omitted = report.spans.last().ok_or("missing omitted suffix")?;
    assert_eq!(
        (
            omitted.offset,
            omitted.length,
            omitted.status,
            omitted.omitted_observation
        ),
        (
            detail_limit,
            length - detail_limit,
            SpanStatus::Omitted,
            true
        )
    );
    assert!(omitted.bytes.is_none());
    Ok(())
}

#[test]
fn retransmission_conflict_order() -> TestResult {
    // Across sequence wrap, the first and third observations agree on B
    // The competing X remains visible even after the later matching copy
    let start = u32::MAX - 1;
    let first = segment(start, 0x10, b"ABC");
    let second = Segment {
        packet_index: 2,
        ..segment(u32::MAX, 0x10, b"XCD")
    };
    let third = Segment {
        packet_index: 3,
        ..segment(u32::MAX, 0x10, b"BC")
    };
    for order in [
        [first, second, third],
        [first, third, second],
        [second, first, third],
        [second, third, first],
        [third, first, second],
        [third, second, first],
    ] {
        let mut range = TcpRange::new(start, 5)?;
        for item in order {
            assert!(range.observe(item)?);
        }
        let report = range.finish();
        assert_eq!(
            (
                report.observed_bytes,
                report.conflicting_bytes,
                report.missing_bytes
            ),
            (3, 1, 1)
        );
        assert_eq!(report.observations.len(), 3);
        assert_eq!(
            report
                .spans
                .iter()
                .map(|span| (span.offset, span.length, span.status, span.bytes.as_deref()))
                .collect::<Vec<_>>(),
            [
                (0, 1, SpanStatus::Observed, Some(b"A".as_slice())),
                (1, 1, SpanStatus::Conflict, None),
                (2, 2, SpanStatus::Observed, Some(b"CD".as_slice())),
                (4, 1, SpanStatus::Gap, None)
            ]
        );
    }
    Ok(())
}

#[test]
fn rejected_segment_slot_free_and_adjacent_control_location() -> TestResult {
    let mut range = TcpRange::new_with_limits(0, 1, 1, 1)?;
    let mut payload = vec![0x55; MAX_SEGMENT_BYTES + 1];
    assert!(range.observe(segment(0, 0, &payload)).is_err());
    assert!(
        range
            .observe(Segment {
                payload_frame_offset: usize::MAX,
                ..segment(0, 0, b"x")
            })
            .is_err()
    );
    // PSH alone carries no sequence-space control evidence
    assert!(!range.observe(segment(0, 0x08, &[]))?);
    payload.pop();
    assert!(range.observe(segment(0, 0, &payload))?);
    let report = range.finish();
    assert_eq!(
        (report.observations.len(), report.omitted_observations),
        (1, 0)
    );
    assert_eq!(
        report.spans.first().and_then(|s| s.bytes.as_deref()),
        Some([0x55].as_slice())
    );

    // Neither half-open payload intersects [100, 103). Only the FINs are retained
    let mut adj = TcpRange::new(100, 3)?;
    for (packet_index, sequence) in [(1, 97), (2, 103)] {
        assert!(adj.observe(Segment {
            packet_index,
            ..segment(sequence, 0x11, b"abc")
        })?);
    }
    let report = adj.finish();
    assert_eq!(
        (
            report.missing_bytes,
            report.observed_bytes,
            report.observations.len()
        ),
        (3, 0, 2)
    );
    for (item, sequence) in report.observations.iter().zip([97, 103]) {
        assert_eq!((item.sequence, item.flags), (sequence, 0x11));
        assert_eq!(item.bytes, [] as [u8; 0]);
        assert_eq!((item.payload_frame_offset, item.range_offset), (54, 0));
    }
    Ok(())
}
