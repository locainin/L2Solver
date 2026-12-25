use super::{LiveStatistics, REVALIDATE_INTERVAL, REVALIDATE_PACKET_BATCH, RevalidationSchedule};
use std::time::{Duration, Instant};

#[test]
fn counters_accumulate_without_claiming_completeness() {
    let mut stats = LiveStatistics::EMPTY;
    assert!(!stats.loss_counters_authoritative());
    stats.record(17, 3, 5);
    stats.record(4, 1, 6);
    assert_eq!(stats.received(), 21);
    assert_eq!(stats.capture_dropped(), 4);
    assert_eq!(stats.interface_dropped(), 6);
    stats.record(u32::MAX, u32::MAX, 0);
    assert_eq!(stats.received(), u32::MAX);
    assert_eq!(stats.capture_dropped(), u32::MAX);
    assert_eq!(stats.interface_dropped(), 6);
}

#[test]
fn saturated_count_tracks_drops() {
    let mut stats = LiveStatistics::from_counters(u32::MAX - 1, 7, 12);
    // Socket deltas accumulate even when the interface counter resets
    stats.record(3, 2, 1);
    assert_eq!(stats, LiveStatistics::from_counters(u32::MAX, 9, 12));
    stats.record(2, 1, 13);
    assert_eq!(stats, LiveStatistics::from_counters(u32::MAX, 10, 13));
}

#[test]
fn revalidation_schedule_batches_packets_and_bounds_interval() {
    let start = Instant::now();
    let mut schedule = RevalidationSchedule::new(start);
    assert!(!schedule.is_due(start));
    assert_eq!(schedule.remaining(start), REVALIDATE_INTERVAL);

    // Stay throttled across a packet burst below the batch threshold
    for _ in 0..(REVALIDATE_PACKET_BATCH - 1) {
        schedule.observe_packet();
        assert!(!schedule.is_due(start));
    }
    schedule.observe_packet();
    assert!(schedule.is_due(start));
    assert_eq!(schedule.remaining(start), Duration::ZERO);

    let after_batch = start + Duration::from_millis(5);
    schedule.record(after_batch);
    assert!(!schedule.is_due(after_batch));
    assert!(
        !schedule.is_due(after_batch + Duration::from_millis(49)),
        "revalidation fired before the interval elapsed"
    );
    assert!(schedule.is_due(after_batch + REVALIDATE_INTERVAL));

    schedule.record(after_batch + REVALIDATE_INTERVAL);
    schedule.mark_due();
    assert!(schedule.is_due(after_batch + REVALIDATE_INTERVAL));
    assert_eq!(
        schedule.remaining(after_batch + REVALIDATE_INTERVAL),
        Duration::ZERO
    );
}
