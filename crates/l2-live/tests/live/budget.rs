use super::budget_impl as budget;
use budget::{Budget, DEFAULT_CAPTURE_DURATION, MAX_CAPTURE_DURATION, StopReason};
use std::time::{Duration, Instant};

#[test]
fn public_packet_count_bounds() {
    assert!(Budget::validate_packet_count(0).is_err());
    assert!(Budget::validate_packet_count(10_000).is_ok());
    assert!(Budget::validate_packet_count(10_001).is_err());
    assert!(budget::validate_capture_limits(1, Duration::from_secs(1)).is_ok());
    assert!(budget::validate_capture_limits(0, Duration::from_secs(1)).is_err());
    assert!(budget::validate_capture_limits(1, Duration::ZERO).is_err());
}

#[test]
fn packet_limit_after_last_packet() {
    let start = Instant::now();
    let mut budget = Budget::new(2, DEFAULT_CAPTURE_DURATION, start);

    assert_eq!(budget.poll(start), None);
    budget.consume_packet();
    assert_eq!(budget.poll(start), None);
    budget.consume_packet();

    assert_eq!(budget.poll(start), Some(StopReason::PacketLimit));
    assert_eq!(budget.poll(start), Some(StopReason::PacketLimit));
    assert_eq!(budget.stop_reason(), Some(StopReason::PacketLimit));
}

#[test]
fn deadline_reports_at_boundary() {
    let start = Instant::now();
    let mut budget = Budget::new(2, DEFAULT_CAPTURE_DURATION, start);
    let boundary = start + DEFAULT_CAPTURE_DURATION;

    let last_tick = start + Duration::new(29, 999_999_999);
    budget.consume_packet();
    assert_eq!(budget.poll(last_tick), None);
    assert_eq!(budget.stop_reason(), None);
    assert_eq!(budget.poll(boundary), Some(StopReason::Deadline));
    // A stale time sample cannot reopen a completed capture
    assert_eq!(budget.poll(last_tick), Some(StopReason::Deadline));
    assert_eq!(
        budget.remaining_duration(boundary + Duration::from_secs(1)),
        Duration::ZERO
    );
    assert_eq!(budget.stop_reason(), Some(StopReason::Deadline));
}

#[test]
fn prioritizes_packet_limit() {
    let start = Instant::now();
    let mut budget = Budget::new(1, DEFAULT_CAPTURE_DURATION, start);
    budget.consume_packet();

    assert_eq!(
        budget.poll(start + DEFAULT_CAPTURE_DURATION),
        Some(StopReason::PacketLimit)
    );
}

#[test]
fn accepts_supported_duration_range() {
    assert!(Budget::validate_duration(Duration::ZERO).is_err());
    assert!(Budget::validate_duration(Duration::from_millis(999)).is_err());
    assert!(Budget::validate_duration(Duration::from_secs(1)).is_ok());
    assert!(Budget::validate_duration(MAX_CAPTURE_DURATION).is_ok());
    assert!(Budget::validate_duration(MAX_CAPTURE_DURATION + Duration::from_millis(1)).is_err());
    assert!(Budget::validate_duration(MAX_CAPTURE_DURATION + Duration::from_secs(1)).is_err());
}

#[test]
fn selected_duration_controls_exact_deadline() {
    let start = Instant::now();
    let duration = Duration::from_secs(75);
    let mut budget = Budget::new(2, duration, start);

    assert_eq!(
        budget.remaining_duration(start + Duration::from_secs(74)),
        Duration::from_secs(1)
    );
    assert_eq!(budget.remaining_duration(start + duration), Duration::ZERO);
    assert_eq!(budget.poll(start + Duration::from_secs(74)), None);
    assert_eq!(budget.poll(start + duration), Some(StopReason::Deadline));
}

#[cfg(target_os = "linux")]
#[test]
fn limits_checked_first() {
    use l2_live::LiveLink;

    // An empty name cannot identify a real interface
    for result in [LiveLink::open("", 0), LiveLink::open("", 10_001)] {
        assert_eq!(
            result.err().map(|error| error.to_string()).as_deref(),
            Some("packet count must be from 1 to 10000")
        );
    }
    let result = LiveLink::open_with_limits("", 1, Duration::ZERO);
    assert_eq!(
        result.err().map(|error| error.to_string()).as_deref(),
        Some("capture duration must be from 1s to 5m")
    );
}
