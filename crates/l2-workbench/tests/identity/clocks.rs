use super::support::{calibration, event};
use crate::support::TestResult;
use l2_workbench::identity::{
    ClockCalibration, ComparisonRequest, CorrelationOptions, CorrelationPlan, TimeRelation,
    correlate, event_identity,
};

fn compare_ab(
    b_ticks: u64,
    calibrations: Vec<ClockCalibration>,
) -> TestResult<(TimeRelation, l2_workbench::identity::CorrelationReport)> {
    let a = event("capture-a", "vlan-7", 3);
    let b = event("capture-b", "vlan-7", b_ticks);
    let plan = CorrelationPlan {
        calibrations,
        comparisons: vec![ComparisonRequest {
            left_event: event_identity(&a)?,
            right_event: event_identity(&b)?,
            clock: "capture-b:clock".into(),
        }],
        ..CorrelationPlan::default()
    };
    let report = correlate(&[a, b], &plan, CorrelationOptions::default())?;
    let relation = report
        .comparisons
        .first()
        .ok_or("missing comparison")?
        .relation;
    Ok((relation, report))
}

#[test]
fn clock_calibration_ordering_uncertainty_and_ambiguity() -> TestResult {
    let mut fractional = calibration("rate", 10, 0);
    fractional.anchor_from = 4;
    fractional.numerator = 1;
    fractional.denominator = 2;

    let cases = [
        (20, Vec::new(), TimeRelation::Unmapped, None),
        (
            20,
            vec![calibration("matched-clock", 10, 2)],
            TimeRelation::Before,
            None,
        ),
        (
            20,
            vec![calibration("matched-clock", 10, 10)],
            TimeRelation::Overlapping,
            None,
        ),
        (
            20,
            vec![calibration("first", 0, 0), calibration("second", 30, 0)],
            TimeRelation::AmbiguousCalibration,
            None,
        ),
        (
            10,
            vec![fractional],
            TimeRelation::Overlapping,
            Some((9_i128, 10_i128)),
        ),
    ];
    for (b_ticks, cals, expected_relation, expected_interval) in cases {
        let (relation, report) = compare_ab(b_ticks, cals)?;
        assert_eq!(relation, expected_relation);
        if let Some((earliest, latest)) = expected_interval {
            let interval = report
                .events
                .first()
                .ok_or("missing event")?
                .times
                .iter()
                .find(|v| v.clock == "capture-b:clock")
                .ok_or("missing mapped clock")?;
            assert_eq!((interval.earliest, interval.latest), (earliest, latest));
        }
    }
    Ok(())
}

#[test]
fn invalid_calibrations_are_rejected() {
    let mut zero_den = calibration("invalid", 10, 0);
    zero_den.denominator = 0;
    let mut unsupported = calibration("unsupported", 10, 0);
    unsupported.evidence.clear();

    for mapping in [zero_den, unsupported] {
        let plan = CorrelationPlan {
            calibrations: vec![mapping],
            ..CorrelationPlan::default()
        };
        assert!(correlate(&[], &plan, CorrelationOptions::default()).is_err());
    }
}

#[test]
fn calibration_validity_windows_and_overflow() -> TestResult {
    // Expired calibration leaves event unmapped
    let mut expired = calibration("expired", 10, 0);
    expired.valid_through = Some(2);
    let report = correlate(
        &[event("capture-a", "vlan-7", 3)],
        &CorrelationPlan {
            calibrations: vec![expired],
            ..CorrelationPlan::default()
        },
        CorrelationOptions::default(),
    )?;
    assert_eq!(report.events.first().ok_or("missing event")?.times.len(), 1);

    // Single-tick validity window maps only the matching boundary
    let events = [
        event("capture-a", "lan", 2),
        event("capture-a", "lan", 3),
        event("capture-a", "lan", 4),
    ];
    let mut single = calibration("single-tick", 10, 0);
    single.valid_from = 3;
    single.valid_through = Some(3);
    let report = correlate(
        &events,
        &CorrelationPlan {
            calibrations: vec![single],
            ..CorrelationPlan::default()
        },
        CorrelationOptions::default(),
    )?;
    assert_eq!(
        report
            .events
            .iter()
            .map(|e| e.times.len())
            .collect::<Vec<_>>(),
        [1, 2, 1]
    );
    let mapped = report
        .events
        .get(1)
        .ok_or("missing boundary event")?
        .times
        .iter()
        .find(|t| t.calibration_id.as_deref() == Some("single-tick"))
        .ok_or("valid boundary was not mapped")?;
    assert_eq!((mapped.earliest, mapped.latest), (13, 13));

    // Overflowing calibration is rejected; uncalibrated u64::MAX serializes as decimal string
    let a = event("capture-a", "vlan-7", u64::MAX);
    let mut large = calibration("large", 0, 0);
    large.valid_through = None;
    large.numerator = u64::MAX;
    let mut plan = CorrelationPlan {
        calibrations: vec![large],
        ..CorrelationPlan::default()
    };
    assert!(
        correlate(
            std::slice::from_ref(&a),
            &plan,
            CorrelationOptions::default()
        )
        .is_err()
    );
    plan.calibrations.clear();
    let report = correlate(&[a], &plan, CorrelationOptions::default())?;
    assert_eq!(
        serde_json::to_value(&report)?.pointer("/events/0/times/0/earliest"),
        Some(&serde_json::Value::String(u64::MAX.to_string()))
    );
    Ok(())
}

#[test]
fn same_clock_event_overlap() -> TestResult {
    let later = event("capture-a", "lan", 20);
    let earlier = event("capture-a", "lan", 10);
    let mut equal = event("capture-a", "lan", 30);
    equal.ticks = Some(10);
    let right_event = event_identity(&earlier)?;
    let plan = CorrelationPlan {
        comparisons: [event_identity(&later)?, event_identity(&equal)?]
            .into_iter()
            .map(|left_event| ComparisonRequest {
                left_event,
                right_event: right_event.clone(),
                clock: "capture-a:clock".into(),
            })
            .collect(),
        ..CorrelationPlan::default()
    };
    let report = correlate(
        &[later, earlier, equal],
        &plan,
        CorrelationOptions::default(),
    )?;
    assert_eq!(
        report
            .comparisons
            .iter()
            .map(|c| c.relation)
            .collect::<Vec<_>>(),
        [TimeRelation::After, TimeRelation::Overlapping]
    );
    Ok(())
}
