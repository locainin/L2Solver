use wifi_discovery::{
    ObservationContext, PmfStatus, SecurityEvidence, SecurityMode, Survey, SurveyLimits,
};

use super::common::TestResult;

#[test]
fn context_limits_and_evidence_merge() -> TestResult {
    let timed = ObservationContext::new(7, 99);
    let timeless = ObservationContext::without_time(8);
    assert_eq!((timed.sequence(), timed.monotonic_ns()), (7, Some(99)));
    assert_eq!((timeless.sequence(), timeless.monotonic_ns()), (8, None));

    for (a, b, c, d) in [
        (0, 1, 1, 1),
        (4_097, 1, 1, 1),
        (1, 0, 1, 1),
        (1, 65_537, 1, 1),
        (1, 1, 0, 1),
        (1, 1, 4_097, 1),
        (1, 1, 1, 0),
        (1, 1, 1, 1_025),
    ] {
        assert!(SurveyLimits::new(a, b, c, d).is_err());
    }
    assert!(!Survey::new(SurveyLimits::new(4_096, 65_536, 4_096, 1_024)?)?.inventory_incomplete());

    let left = SecurityEvidence::new(SecurityMode::Open, false, false, PmfStatus::Capable);
    let right = SecurityEvidence::new(SecurityMode::Wpa2Personal, true, true, PmfStatus::Required);
    assert!(!left.tkip() && !left.wps());
    for merged in [left.merged(right), right.merged(left)] {
        assert_eq!(
            (
                merged.mode(),
                merged.tkip(),
                merged.wps(),
                merged.pmf(),
                merged.complete(),
                merged.inconsistent(),
            ),
            (
                SecurityMode::Open,
                true,
                true,
                PmfStatus::Capable,
                false,
                true
            )
        );
    }
    Ok(())
}
