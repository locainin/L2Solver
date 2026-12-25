use wifi_discovery::{Survey, SurveyError, SurveyLimits, WirelessInput};

use super::common::{AP, TestResult, context, first_ap};
use super::frames::{beacon_frame, radiotap_at, rsn_psk};

#[test]
fn dwell_tracking_validation_and_limits() -> TestResult {
    let mut survey = Survey::new(SurveyLimits::default())?;
    survey.record_radio_schedule(2, 1_000)?;
    survey.record_channel_dwell(2, 2_437, 25)?;
    survey.record_channel_dwell(2, 2_412, 400)?;
    survey.record_channel_dwell(2, 2_437, 75)?;
    let cov = survey.channel_coverage(2)?;
    assert_eq!(
        (
            cov.radio(),
            cov.total_scheduled_ns(),
            cov.observed_ns(),
            cov.coverage_basis_points()
        ),
        (2, 1_000, 500, 5_000)
    );
    let chans: Vec<_> = cov
        .channels()
        .iter()
        .map(|c| (c.frequency_mhz(), c.dwell_ns()))
        .collect();
    assert_eq!(chans, vec![(2_412, 400), (2_437, 100)]);

    survey.record_radio_schedule(1, 100)?;
    assert_eq!(
        survey.record_channel_dwell(1, 2_412, 101),
        Err(SurveyError::DwellExceedsSchedule {
            radio: 1,
            observed_ns: 101,
            scheduled_ns: 100,
        })
    );
    assert_eq!(
        survey.record_channel_dwell(1, 0, 100),
        Err(SurveyError::InvalidFrequency { frequency_mhz: 0 })
    );
    let r1 = survey.channel_coverage(1)?;
    assert_eq!((r1.observed_ns(), r1.channels().len()), (0, 0));

    let mut bounded = Survey::new(SurveyLimits::new(4, 4, 4, 1)?)?;
    assert_eq!(
        bounded.record_channel_dwell(1, 2_412, 1),
        Err(SurveyError::UnknownRadio(1))
    );
    bounded.record_radio_schedule(1, 100)?;
    bounded.record_channel_dwell(1, 2_412, 100)?;
    assert_eq!(bounded.record_radio_schedule(1, 100), Ok(()));
    assert_eq!(
        bounded.record_radio_schedule(1, 99),
        Err(SurveyError::DwellExceedsSchedule {
            radio: 1,
            observed_ns: 100,
            scheduled_ns: 99,
        })
    );
    assert_eq!(
        bounded.record_channel_dwell(1, 2_437, 0),
        Err(SurveyError::ChannelLimit { maximum: 1 })
    );
    assert!(!bounded.inventory_incomplete());
    Ok(())
}

#[test]
fn unordered_radio_schedules_and_channel_mapping() -> TestResult {
    let mut survey = Survey::new(SurveyLimits::new(4, 4, 4, 3)?)?;
    for (radio, sched) in [(9, 100), (2, 50), (5, 30)] {
        survey.record_radio_schedule(radio, sched)?;
    }
    survey.record_radio_schedule(2, 40)?;
    survey.record_channel_dwell(9, 2_437, 20)?;
    assert_eq!(
        survey.record_radio_schedule(9, 19),
        Err(SurveyError::DwellExceedsSchedule {
            radio: 9,
            observed_ns: 20,
            scheduled_ns: 19,
        })
    );
    assert_eq!(
        survey.record_radio_schedule(4, 10),
        Err(SurveyError::ChannelLimit { maximum: 3 })
    );
    for (radio, sched, obs, count) in [(9, 100, 20, 1), (2, 40, 0, 0), (5, 30, 0, 0)] {
        let cov = survey.channel_coverage(radio)?;
        assert_eq!(
            (
                cov.total_scheduled_ns(),
                cov.observed_ns(),
                cov.channels().len()
            ),
            (sched, obs, count)
        );
    }

    let cases = [
        (2_417, Some(2)),
        (2_484, Some(14)),
        (5_180, Some(36)),
        (5_935, Some(2)),
        (5_955, Some(1)),
        (5_960, None),
        (9_999, None),
    ];
    for (frequency, expected) in cases {
        let frame = beacon_frame(AP, b"Corp", 0x0010, None, &rsn_psk(0, false));
        let mut s = Survey::new(SurveyLimits::default())?;
        s.observe(
            WirelessInput::Radiotap(&radiotap_at(&frame, frequency)),
            context(u64::from(frequency)),
        );
        assert_eq!(first_ap(&s)?.channel(), expected);
    }
    Ok(())
}

#[test]
fn dwell_overflow_radios() -> TestResult {
    let mut survey = Survey::new(SurveyLimits::new(1, 1, 1, 2)?)?;
    survey.record_radio_schedule(1, u64::MAX)?;
    survey.record_radio_schedule(2, 0)?;
    assert_eq!(survey.channel_coverage(2)?.coverage_basis_points(), 0);
    survey.record_radio_schedule(2, 3)?;
    survey.record_channel_dwell(1, 2_412, u64::MAX - 1)?;
    survey.record_channel_dwell(2, 2_412, 2)?;

    // The channel budget spans radios, but existing entries can still grow
    assert_eq!(
        survey.record_channel_dwell(1, 2_437, 1),
        Err(SurveyError::ChannelLimit { maximum: 2 })
    );
    assert_eq!(
        survey.record_channel_dwell(1, 2_412, 2),
        Err(SurveyError::ArithmeticOverflow)
    );
    assert_eq!(survey.channel_coverage(1)?.observed_ns(), u64::MAX - 1);
    survey.record_channel_dwell(1, 2_412, 1)?;
    let full = survey.channel_coverage(1)?;
    assert_eq!(
        (full.observed_ns(), full.coverage_basis_points()),
        (u64::MAX, 10_000)
    );
    let other = survey.channel_coverage(2)?;
    assert_eq!(
        (other.observed_ns(), other.coverage_basis_points()),
        (2, 6_666)
    );
    Ok(())
}
