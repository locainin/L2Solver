#[path = "../src/replay_time.rs"]
mod replay_time;
use l2_capture::{CaptureTimestamp, TimestampResolution, TimestampSource};

const fn stamp(
    ticks: u64,
    resolution: TimestampResolution,
    offset_seconds: i64,
) -> CaptureTimestamp {
    CaptureTimestamp::new(
        ticks,
        resolution,
        offset_seconds,
        TimestampSource::CaptureFile,
    )
}

#[test]
fn timestamps_bound_offsets_and_precision() -> Result<(), l2_capture::MetadataError> {
    assert_eq!(
        replay_time::nanoseconds(stamp(1234, TimestampResolution::decimal(3)?, -1)),
        234_000_000
    );
    assert_eq!(
        replay_time::nanoseconds(stamp(3, TimestampResolution::binary(1)?, 0)),
        1_500_000_000
    );
    assert_eq!(
        replay_time::nanoseconds(stamp(u64::MAX, TimestampResolution::decimal(127)?, 0,)),
        0
    );
    assert_eq!(
        replay_time::nanoseconds(stamp(u64::MAX, TimestampResolution::binary(127)?, 0,)),
        0
    );
    assert_eq!(
        replay_time::nanoseconds(stamp(1, TimestampResolution::decimal(0)?, i64::MIN)),
        (i128::from(i64::MIN) + 1) * 1_000_000_000
    );
    Ok(())
}

#[test]
fn fractional_ticks_round_down_before_signed_offset() -> Result<(), l2_capture::MetadataError> {
    let decimal = TimestampResolution::decimal(10)?;
    let binary = TimestampResolution::binary(10)?;
    for (ticks, resolution, expected) in [
        (9, decimal, -1_000_000_000),
        (10, decimal, -999_999_999),
        (1, binary, -999_023_438),
        (1023, binary, -976_563),
        (1024, binary, 0),
    ] {
        assert_eq!(
            replay_time::nanoseconds(stamp(ticks, resolution, -1)),
            expected
        );
    }
    Ok(())
}

#[test]
fn last_resolutions_that_can_reach_one_nanosecond() -> Result<(), l2_capture::MetadataError> {
    // One nanosecond takes 10^19 decimal ticks or 2^84 / 5^9 binary ticks
    for (resolution, finer, first_tick) in [
        (
            TimestampResolution::decimal(28)?,
            TimestampResolution::decimal(29)?,
            10_u64.pow(19),
        ),
        (
            TimestampResolution::binary(93)?,
            TimestampResolution::binary(94)?,
            9_903_520_314_283_042_200,
        ),
    ] {
        let base = i128::from(i64::MAX) * 1_000_000_000;
        for (ticks, scale, extra) in [
            (first_tick - 1, resolution, 0),
            (first_tick, resolution, 1),
            (u64::MAX, finer, 0),
        ] {
            assert_eq!(
                replay_time::nanoseconds(stamp(ticks, scale, i64::MAX)),
                base + extra,
                "{ticks} at {scale:?}"
            );
        }
    }
    Ok(())
}
