use super::*;
use crate::{
    artifact::ArtifactValidationFormat,
    derivation::{CounterByteOrder, CounterWidth, SeedCounterOrder},
    protocol::{
        Direction, RelationalCoordinateBasis, RelationalCounterReset, RelationalParserScope,
    },
};

fn sample_rule(seed_marker: Vec<u8>, payload_marker: Vec<u8>) -> RelationalTransformRule {
    RelationalTransformRule {
        seed_locator: RelationalByteRangeLocator {
            coordinate_basis: RelationalCoordinateBasis::MessageStartV1,
            direction: Direction::FirstToSecond,
            marker_offset: 0,
            marker: seed_marker,
            value_offset: 2,
            value_length: Some(4),
            declared_length: None,
        },
        payload_locator: RelationalByteRangeLocator {
            coordinate_basis: RelationalCoordinateBasis::MessageStartV1,
            direction: Direction::FirstToSecond,
            marker_offset: 0,
            marker: payload_marker,
            value_offset: 2,
            value_length: None,
            declared_length: None,
        },
        operation: RelationalOperationTemplate::Sha256CounterXor(RelationalSha256CounterXor {
            initial_counter: 0,
            counter_width: CounterWidth::OneByte,
            counter_byte_order: CounterByteOrder::BigEndian,
            seed_order: SeedCounterOrder::SeedThenCounter,
        }),
        counter_reset: RelationalCounterReset::Continuous,
        parser_scope: RelationalParserScope::EachSession,
        parser_format: ArtifactValidationFormat::Png,
    }
}

#[test]
fn failed_insert_preserves_existing_entries_and_capacity() {
    let entry_size = mem::size_of::<Entry>();
    let rule_a = sample_rule(vec![1], vec![2]);
    let rule_b = sample_rule(vec![3; 64], vec![4; 64]);
    // Enough for one entry plus its 2 marker bytes, not enough for rule_b's 128 marker bytes
    let mut history = RelationalReplayHistory::new(entry_size + 16);
    assert!(history.register_published_rule(&rule_a));
    history.finish();
    let storage_before = history.storage_bytes();
    let cap_before = history.entries.capacity();

    assert!(!history.register_published_rule(&rule_b));
    assert!(!history.is_complete());
    assert_eq!(history.storage_bytes(), storage_before);
    assert_eq!(history.entries.capacity(), cap_before);
    assert_eq!(history.lookup(&rule_a), Some(ReplayDisposition::Published));
}

#[test]
fn over_capacity_insert_does_not_leak_entry_capacity() {
    let entry_size = mem::size_of::<Entry>();
    let rule_a = sample_rule(vec![1], vec![2]);
    let rule_b = sample_rule(vec![3], vec![4]);
    let mut history = RelationalReplayHistory::new(entry_size + 4);
    assert!(history.register_published_rule(&rule_a));
    history.finish();
    let cap_before = history.entries.capacity();
    let storage_before = history.storage_bytes();

    // Full at 1 entry: inserting a second entry must fail without growing or wiping history
    assert!(!history.record_rejection(&rule_b));
    assert!(!history.is_complete());
    assert_eq!(history.entries.capacity(), cap_before);
    assert_eq!(history.storage_bytes(), storage_before);
    assert_eq!(history.lookup(&rule_a), Some(ReplayDisposition::Published));
}
