use l2_workbench::measurement::{Clock, IntervalStatus, TimedSample, measure_timing};
use std::error::Error;

fn clock(id: &str, scope: &str) -> Result<Clock, Box<dyn Error>> {
    Ok(Clock::new(id, scope, 10, 6, 0)?)
}

const fn sample(packet: u64, clock: Clock, ticks: Option<u64>) -> TimedSample {
    TimedSample {
        packet,
        clock,
        ticks,
    }
}

#[test]
fn same_clock_deltas_missing_ticks() -> Result<(), Box<dyn Error>> {
    let domain = clock("capture-clock-a", "interface-0")?;
    let report = measure_timing(&[
        sample(1, domain.clone(), Some(100)),
        sample(2, domain.clone(), Some(106)),
        sample(3, domain.clone(), None),
        sample(4, domain, Some(120)),
    ])?;
    assert!(report.comparable);
    assert_eq!(
        report
            .intervals
            .first()
            .and_then(|interval| interval.delta_ticks),
        Some(6)
    );
    assert_eq!(
        report.intervals.get(1).map(|interval| interval.status),
        Some(IntervalStatus::MissingTimestamp)
    );
    assert_eq!(
        report.intervals.get(2).map(|interval| interval.status),
        Some(IntervalStatus::MissingTimestamp)
    );
    assert_eq!(report.missing_samples, 1);
    Ok(())
}

#[test]
fn different_scopes_cross_domain_intervals() -> Result<(), Box<dyn Error>> {
    let same = clock("clock-a", "interface-0")?;
    let different_clock = clock("clock-b", "interface-0")?;
    let report = measure_timing(&[
        sample(1, same.clone(), Some(10)),
        sample(2, different_clock, Some(11)),
    ])?;
    assert!(!report.comparable);
    assert_eq!(
        report.intervals.first().map(|interval| interval.status),
        Some(IntervalStatus::ClockMismatch)
    );
    assert_eq!(report.clock_mismatches, 1);

    let different_scope = clock("clock-a", "interface-1")?;
    let report = measure_timing(&[
        sample(1, same, Some(10)),
        sample(2, different_scope, Some(11)),
    ])?;
    assert!(!report.comparable);
    assert_eq!(report.scope_mismatches, 1);
    Ok(())
}

#[test]
fn backward_ticks_reported_wrapping() -> Result<(), Box<dyn Error>> {
    let domain = clock("clock-a", "capture-0")?;
    let report = measure_timing(&[
        sample(1, domain.clone(), Some(90)),
        sample(2, domain, Some(12)),
    ])?;
    assert!(report.comparable);
    assert_eq!(report.backwards_intervals, 1);
    assert_eq!(
        report.intervals.first().map(|interval| interval.status),
        Some(IntervalStatus::Backwards)
    );
    assert_eq!(
        report
            .intervals
            .first()
            .and_then(|interval| interval.delta_ticks),
        None
    );
    Ok(())
}

#[test]
fn resolution_offset_not_silently_normalized() -> Result<(), Box<dyn Error>> {
    let base = clock("clock-a", "capture-0")?;
    let different_resolution = Clock::new("clock-a", "capture-0", 10, 9, 0)?;
    let report = measure_timing(&[
        sample(1, base.clone(), Some(1)),
        sample(2, different_resolution, Some(2)),
    ])?;
    assert!(!report.comparable);
    assert_eq!(report.clock_mismatches, 1);

    let different_offset = Clock::new("clock-a", "capture-0", 10, 6, 1)?;
    let report = measure_timing(&[
        sample(1, base, Some(1)),
        sample(2, different_offset, Some(2)),
    ])?;
    assert!(!report.comparable);
    assert_eq!(report.clock_mismatches, 1);
    Ok(())
}

#[test]
fn clock_labels_and_resolution_at_limits() -> Result<(), Box<dyn Error>> {
    use l2_workbench::measurement::MeasurementError;
    let id = "é".repeat(64);
    let scope = "s".repeat(256);
    let base = Clock::new(&id, &scope, 2, 127, i64::MIN)?;
    for invalid in [
        Clock {
            id: format!("{id}x"),
            ..base.clone()
        },
        Clock {
            scope: format!("{scope}x"),
            ..base.clone()
        },
        Clock {
            id: String::new(),
            ..base.clone()
        },
        Clock {
            scope: String::new(),
            ..base.clone()
        },
        Clock {
            id: "a\nb".into(),
            ..base.clone()
        },
        Clock {
            scope: "a\0b".into(),
            ..base.clone()
        },
        Clock {
            radix: 8,
            ..base.clone()
        },
        Clock {
            exponent: 128,
            ..base.clone()
        },
    ] {
        // Callers can supply a modified public clock after construction
        assert!(matches!(
            measure_timing(&[
                sample(1, base.clone(), Some(0)),
                sample(2, invalid, Some(1))
            ]),
            Err(MeasurementError::InvalidClock)
        ));
    }
    Ok(())
}

#[test]
fn packet_order_is_strict_even_without_ticks() -> Result<(), Box<dyn Error>> {
    use l2_workbench::measurement::MeasurementError;
    let clock = clock("a", "s")?;
    for (a, b) in [(0, 1), (1, 0), (1, 1), (3, 2)] {
        assert!(matches!(
            measure_timing(&[
                sample(a, clock.clone(), None),
                sample(b, clock.clone(), None)
            ]),
            Err(MeasurementError::InvalidPacketOrder)
        ));
    }
    Ok(())
}

#[test]
fn full_timing_series_accepts_equal_ticks() -> Result<(), Box<dyn Error>> {
    use l2_workbench::measurement::MeasurementError;
    assert!(matches!(
        measure_timing(&[]),
        Err(MeasurementError::InvalidTimingSeries)
    ));
    let clock = clock("a", "s")?;
    let mut samples: Vec<_> = (1..=4096)
        .map(|n| sample(n, clock.clone(), Some(u64::MAX)))
        .collect();
    let report = measure_timing(&samples)?;
    assert_eq!(report.intervals.len(), 4095);
    for (interval, from) in report.intervals.iter().zip(1..) {
        assert_eq!((interval.from_packet, interval.to_packet), (from, from + 1));
        assert_eq!(
            (interval.status, interval.delta_ticks),
            (IntervalStatus::Measured, Some(0))
        );
    }
    samples.push(sample(4097, clock, None));
    assert!(matches!(
        measure_timing(&samples),
        Err(MeasurementError::InvalidTimingSeries)
    ));
    Ok(())
}

#[test]
fn local_intervals_resume_after_clock_changes() -> Result<(), Box<dyn Error>> {
    let a = clock("clock", "one")?;
    let b = Clock::new("clock", "one", 2, 6, 0)?;
    let c = clock("other", "two")?;
    let report = measure_timing(&[
        sample(1, a, Some(1)),
        sample(3, b, Some(2)),
        sample(7, c.clone(), Some(0)),
        sample(8, c, Some(u64::MAX)),
    ])?;
    assert!(!report.comparable);
    assert_eq!((report.scope_mismatches, report.clock_mismatches), (1, 1));
    assert_eq!(
        report
            .intervals
            .iter()
            .map(|i| (i.status, i.delta_ticks))
            .collect::<Vec<_>>(),
        [
            (IntervalStatus::ClockMismatch, None),
            (IntervalStatus::ScopeMismatch, None),
            (IntervalStatus::Measured, Some(u64::MAX))
        ]
    );
    Ok(())
}
