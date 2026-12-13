use std::error::Error;

use wifi_audit::{
    Assessment, CoverageStatus, Finding, PmfRequirement, Verdict, WirelessNetworkPolicy,
    WirelessPolicy, assess,
};
use wifi_core::MacAddress;
use wifi_discovery::{ObservationContext, SecurityMode, Survey, SurveyLimits, WirelessInput};

pub type TestResult<T = ()> = Result<T, Box<dyn Error>>;

pub const EXPECTED_AP: [u8; 6] = [0x02, 0, 0, 0, 0, 1];
pub const ROGUE_AP: [u8; 6] = [0x02, 0, 0, 0, 0, 9];

fn len_byte(length: usize) -> u8 {
    u8::try_from(length).unwrap_or(0)
}

pub fn rsn(akms: &[u8], capabilities: u16) -> Vec<u8> {
    let mut body = Vec::from(1_u16.to_le_bytes());
    body.extend_from_slice(&[0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4]);
    let count = u16::try_from(akms.len()).unwrap_or(0);
    body.extend_from_slice(&count.to_le_bytes());
    for &akm in akms {
        body.extend_from_slice(&[0x00, 0x0f, 0xac, akm]);
    }
    body.extend_from_slice(&capabilities.to_le_bytes());
    let mut ie = vec![48, len_byte(body.len())];
    ie.extend_from_slice(&body);
    ie
}

pub fn rsn_sae() -> Vec<u8> {
    rsn(&[8], 0x00c0)
}

pub fn wpa() -> Vec<u8> {
    let body = [
        0x00, 0x50, 0xf2, 1, 1, 0, 0x00, 0x50, 0xf2, 4, 1, 0, 0x00, 0x50, 0xf2, 4, 1, 0, 0x00,
        0x50, 0xf2, 2,
    ];
    let mut ie = vec![221, len_byte(body.len())];
    ie.extend_from_slice(&body);
    ie
}

pub fn beacon_raw(
    bssid: [u8; 6],
    ssid: Option<&[u8]>,
    capability: u16,
    channel: Option<u8>,
    elements: &[u8],
) -> Vec<u8> {
    let mut frame = vec![0x80, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 100, 0]);
    frame.extend_from_slice(&capability.to_le_bytes());
    if let Some(value) = ssid {
        frame.extend_from_slice(&[0, len_byte(value.len())]);
        frame.extend_from_slice(value);
    }
    if let Some(ch) = channel {
        frame.extend_from_slice(&[3, 1, ch]);
    }
    frame.extend_from_slice(elements);
    frame
}

pub fn beacon_with(bssid: [u8; 6], ssid: &[u8], capability: u16, elements: &[u8]) -> Vec<u8> {
    beacon_raw(bssid, Some(ssid), capability, Some(36), elements)
}

pub fn beacon_named(bssid: [u8; 6], ssid: &[u8], secure: bool, wps: bool) -> Vec<u8> {
    let mut elements = Vec::new();
    if wps {
        elements.extend_from_slice(&[221, 4, 0x00, 0x50, 0xf2, 4]);
    }
    if secure {
        elements.extend_from_slice(&rsn_sae());
    }
    beacon_with(bssid, ssid, if secure { 0x0010 } else { 0 }, &elements)
}

pub fn beacon(bssid: [u8; 6], secure: bool, wps: bool) -> Vec<u8> {
    beacon_named(bssid, b"Corp", secure, wps)
}

pub fn policy_with(include_bssid: bool, pmf: PmfRequirement) -> TestResult<WirelessPolicy> {
    let mut net = WirelessNetworkPolicy::new(b"Corp".to_vec())?
        .with_security_modes(vec![SecurityMode::Wpa3Personal])?
        .with_pmf(pmf)
        .with_allowed_channels(vec![36])?;
    if include_bssid {
        net = net
            .with_allowed_bssids(vec![MacAddress::new(EXPECTED_AP)])?
            .with_wps_allowed(false);
    }
    Ok(WirelessPolicy::new(vec![net])?.with_unlisted_ssids_forbidden(true))
}

pub fn observe_frames(frames: &[(u64, u64, &[u8])]) -> TestResult<Survey> {
    let mut survey = Survey::new(SurveyLimits::default())?;
    for &(seq, ts, frame) in frames {
        survey.observe(
            WirelessInput::Ieee80211(frame),
            ObservationContext::new(seq, ts),
        );
    }
    Ok(survey)
}

pub fn assess_frame(frame: &[u8], sequence: u64) -> TestResult<Assessment> {
    let survey = observe_frames(&[(sequence, 1_000, frame)])?;
    Ok(assess(
        &survey,
        &policy_with(true, PmfRequirement::Required)?,
        &[],
    )?)
}

pub fn verdict(assessment: &Assessment, id: &str) -> Option<Verdict> {
    assessment.finding(id).map(Finding::verdict)
}

pub fn passive_status(assessment: &Assessment) -> TestResult<CoverageStatus> {
    Ok(assessment
        .coverage("WIFI-PASSIVE-SURVEY")
        .ok_or("missing passive coverage")?
        .status())
}
