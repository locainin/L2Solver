use std::error::Error;

use wifi_core::MacAddress;
use wifi_discovery::{
    AccessPoint, ObservationContext, ObservationStatus, Station, Survey, SurveyLimits,
    WirelessInput,
};

pub type TestResult<T = ()> = Result<T, Box<dyn Error>>;

pub const AP: [u8; 6] = [0x02, 0, 0, 0, 0, 1];
pub const STATION: [u8; 6] = [0x02, 0, 0, 0, 0, 2];

pub const fn context(sequence: u64) -> ObservationContext {
    ObservationContext::new(sequence, sequence.saturating_mul(1_000))
}

#[track_caller]
pub fn assert_status(
    survey: &mut Survey,
    input: WirelessInput<'_>,
    sequence: u64,
    expected: ObservationStatus,
) {
    assert_eq!(survey.observe(input, context(sequence)), expected);
}

#[track_caller]
pub fn obs_ie(survey: &mut Survey, frame: &[u8], sequence: u64, expected: ObservationStatus) {
    assert_status(survey, WirelessInput::Ieee80211(frame), sequence, expected);
}

#[track_caller]
pub fn obs_rt(survey: &mut Survey, bytes: &[u8], sequence: u64, expected: ObservationStatus) {
    assert_status(survey, WirelessInput::Radiotap(bytes), sequence, expected);
}

pub fn survey_one(frame: &[u8], sequence: u64, expected: ObservationStatus) -> TestResult<Survey> {
    let mut survey = Survey::new(SurveyLimits::default())?;
    obs_ie(&mut survey, frame, sequence, expected);
    Ok(survey)
}

pub fn first_ap(survey: &Survey) -> TestResult<&AccessPoint> {
    survey
        .access_points()
        .next()
        .ok_or_else(|| "missing AP".into())
}

pub fn first_sta(survey: &Survey) -> TestResult<&Station> {
    survey
        .stations()
        .next()
        .ok_or_else(|| "missing station".into())
}

pub fn sta_bssid(station: &Station) -> Option<[u8; 6]> {
    station.associated_bssid().map(MacAddress::octets)
}
