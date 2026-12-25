use super::*;
use crate::protocol::observation::analyze::observe_regions;
use crate::protocol::observation::model::{ObservationPlan, ObservationProvenance};
use crate::protocol::observation::provenance::byte_observation_cost;
use crate::protocol::{Direction, MessageRole, MessageSample};
use std::error::Error;

type TestResult = Result<(), Box<dyn Error>>;

fn ctx(source: &str, session: u64) -> MessageContext {
    MessageContext {
        source: source.to_owned(),
        scope: "tcp".to_owned(),
        session,
        direction: Direction::FirstToSecond,
    }
}

#[test]
fn tight_region_budget_charges_first_occurrence_once_without_empty_region_value() -> TestResult {
    let bytes = [0xaa_u8, 0xbb];
    let input = ObservationInput {
        message: MessageSample {
            sample: 1,
            role: MessageRole::Unclassified,
            bytes: &bytes,
            context: Some(ctx("src", 1)),
        },
        provenance: ObservationProvenance::Literal { mappings: &[] },
    };
    let baseline = observe_regions(
        std::slice::from_ref(&input),
        &ObservationPlan {
            region_ranges: vec![SampleRange {
                sample: 1,
                range: ByteRange { start: 0, end: 2 },
            }],
            limits: ObservationLimits::default(),
        },
    )?;
    let first_fact = baseline
        .byte_observations
        .first()
        .ok_or("baseline observation missing")?;
    let obs_cost = byte_observation_cost(first_fact);
    let region_cost = size_of::<RegionObservation>() + "src".len() + "tcp".len();
    let value_and_first_occurrence_cost =
        size_of::<RegionValue>() + bytes.len() + size_of::<usize>();
    let exact_budget = obs_cost + region_cost + value_and_first_occurrence_cost;
    assert_eq!(baseline.coverage.report_bytes_retained, exact_budget);

    let tight = observe_regions(
        &[input],
        &ObservationPlan {
            region_ranges: vec![SampleRange {
                sample: 1,
                range: ByteRange { start: 0, end: 2 },
            }],
            limits: ObservationLimits {
                max_report_bytes: exact_budget,
                ..ObservationLimits::default()
            },
        },
    )?;
    assert!(tight.coverage.complete);
    assert_eq!(tight.coverage.report_bytes_retained, exact_budget);
    assert_eq!(tight.regions.len(), 1);
    let region = tight.regions.first().ok_or("region missing")?;
    assert_eq!(region.values.len(), 1);
    let value = region.values.first().ok_or("value missing")?;
    assert_eq!(value.observation_indices, [0]);
    Ok(())
}

#[test]
fn max_region_values_is_enforced_globally_across_region_groups() -> TestResult {
    let bytes = [0x11_u8, 0x22];
    let inputs = [
        ObservationInput {
            message: MessageSample {
                sample: 1,
                role: MessageRole::Unclassified,
                bytes: &bytes,
                context: Some(ctx("src-a", 1)),
            },
            provenance: ObservationProvenance::Literal { mappings: &[] },
        },
        ObservationInput {
            message: MessageSample {
                sample: 2,
                role: MessageRole::Unclassified,
                bytes: &bytes,
                context: Some(ctx("src-b", 2)),
            },
            provenance: ObservationProvenance::Literal { mappings: &[] },
        },
    ];
    let report = observe_regions(
        &inputs,
        &ObservationPlan {
            region_ranges: vec![
                SampleRange {
                    sample: 1,
                    range: ByteRange { start: 0, end: 1 },
                },
                SampleRange {
                    sample: 2,
                    range: ByteRange { start: 0, end: 1 },
                },
            ],
            limits: ObservationLimits {
                max_region_values: 1,
                ..ObservationLimits::default()
            },
        },
    )?;
    assert_eq!(report.coverage.region_values_retained, 1);
    assert_eq!(report.coverage.omitted_region_values, 1);
    assert!(!report.coverage.complete);
    let retained_values: usize = report
        .regions
        .iter()
        .map(|region| region.values.len())
        .sum();
    assert_eq!(retained_values, 1);
    assert!(report.regions.iter().all(|region| {
        region
            .values
            .iter()
            .all(|value| !value.observation_indices.is_empty())
    }));
    Ok(())
}
