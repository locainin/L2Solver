use super::LiveStatistics;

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
