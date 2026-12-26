use super::*;
use crate::protocol::{Direction, MessageContext, MessageRole};
use std::error::Error;

type TestResult = Result<(), Box<dyn Error>>;

fn sample(id: u64, bytes: &[u8], session: u64) -> MessageSample<'_> {
    MessageSample {
        sample: id,
        role: MessageRole::Unclassified,
        bytes,
        context: Some(MessageContext {
            source: "source-a".to_owned(),
            scope: "scope-a".to_owned(),
            session,
            direction: Direction::FirstToSecond,
        }),
    }
}

#[test]
fn short_and_empty_heldout_samples_keep_training_selector_and_report_range_unavailable()
-> TestResult {
    let samples = [
        sample(1, b"AA", 10),
        sample(2, b"AA", 11),
        sample(3, b"BB", 12),
        sample(4, b"BB", 13),
        sample(5, b"A", 14),
        sample(6, b"", 15),
    ];
    let limits = MessageFamilyLimits {
        max_selector_offset: 0,
        max_selector_width: 2,
        ..MessageFamilyLimits::default()
    };
    let report = discover_message_families(&samples, &[1, 2, 3, 4], limits)?;
    let two_byte = report
        .selectors
        .iter()
        .find(|selector| selector.range == ByteRange { start: 0, end: 2 })
        .ok_or("2-byte training selector dropped by short/empty held-out samples")?;
    assert!(two_byte.training_coverage_complete);
    assert_eq!(two_byte.families.len(), 2);
    assert!(two_byte.unassigned.iter().any(|item| {
        item.sample == 5
            && item.reason == UnassignedFamilyReason::RangeUnavailable
            && item.value.is_none()
    }));
    assert!(two_byte.unassigned.iter().any(|item| {
        item.sample == 6
            && item.reason == UnassignedFamilyReason::RangeUnavailable
            && item.value.is_none()
    }));
    Ok(())
}

#[test]
fn finish_family_report_keeps_fitting_selector_prefix_under_tight_budget() -> TestResult {
    let samples = [
        sample(1, b"AX", 10),
        sample(2, b"AX", 11),
        sample(3, b"BY", 12),
        sample(4, b"BY", 13),
    ];
    let base_limits = MessageFamilyLimits {
        max_selector_offset: 1,
        max_selector_width: 1,
        ..MessageFamilyLimits::default()
    };
    let training_ids = training_id_set(&samples, &[1, 2, 3, 4])?;
    let admitted = admit_samples(&samples, &training_ids, base_limits.max_samples)?;
    let inputs = observation_inputs(admitted.samples.as_slice())?;
    let range_plan = candidate_ranges(admitted.samples.as_slice(), base_limits)?;
    let obs_limits = observation_limits(base_limits, range_plan.ranges.len());
    let observations = observe_regions(
        &inputs,
        &ObservationPlan {
            region_ranges: range_plan.ranges,
            limits: obs_limits,
        },
    )?;
    let full = finish_family_report(
        &samples,
        &training_ids,
        &admitted,
        observations.clone(),
        range_plan.omissions,
        base_limits,
    )?;
    assert_eq!(full.selectors.len(), 2);
    let first_selector = full.selectors.first().ok_or("first selector missing")?;
    let first_size = selector_size(first_selector);
    let obs_bytes = observations.coverage.report_bytes_retained;
    // Budget fits observation storage plus exactly the first selector, but not the second
    let one_selector_budget = obs_bytes + first_size;
    let tight = finish_family_report(
        &samples,
        &training_ids,
        &admitted,
        observations,
        range_plan.omissions,
        MessageFamilyLimits {
            max_report_bytes: one_selector_budget,
            ..base_limits
        },
    )?;
    assert_eq!(tight.selectors.len(), 1);
    let retained_first = tight.selectors.first().ok_or("retained selector missing")?;
    assert_eq!(retained_first.range, first_selector.range);
    assert_eq!(tight.omitted_selectors, 1);
    assert!(!tight.complete);
    assert_eq!(tight.report_bytes_retained, one_selector_budget);
    Ok(())
}
