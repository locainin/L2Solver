use std::{error::Error, time::Duration};

use l2_active::{
    Limits,
    discovery::{DcbxApplication, DcbxApplicationSelector, DcbxEts, DcbxPfc, DcbxProfile, DcbxTsa},
};
use l2_canary::{AgentId, AgentKey, Canary, CanaryIdentity, RunId, SessionKey};
use l2_core::MacAddress;

use crate::ActiveAssessmentAcknowledgement;

pub type TestResult<T = ()> = Result<T, Box<dyn Error>>;

pub fn mac(last: u8) -> TestResult<MacAddress> {
    Ok(MacAddress::new([2, 0, 0, 0, 0, last])?)
}

pub fn ack() -> TestResult<ActiveAssessmentAcknowledgement> {
    Ok(ActiveAssessmentAcknowledgement::new(true, true)?)
}

pub fn limits(secs: u64) -> TestResult<Limits> {
    Ok(Limits::new(Duration::from_secs(secs), 32, 65_536)?)
}

// Test fixtures need distinct opaque values without depending on specific bytes
pub fn fresh_nonce(tag: u64) -> [u8; l2_canary::NONCE_LEN] {
    use std::{collections::hash_map::RandomState, hash::BuildHasher};
    let state = RandomState::new();
    let hi = state.hash_one(tag);
    let lo = state.hash_one(tag ^ u64::MAX);
    ((u128::from(hi) << 64) | u128::from(lo)).to_be_bytes()
}

pub fn canary_context(
    seq: u64,
    nonce: [u8; 16],
) -> TestResult<(CanaryIdentity, Canary, SessionKey)> {
    let source_agent = AgentId::new([0x22; 16])?;
    let identity = CanaryIdentity::new(
        RunId::from_recorded([0x11; 16])?,
        source_agent,
        AgentId::new([0x33; 16])?,
    )?;
    let canary = Canary::new(identity, seq, nonce)?;
    let key = SessionKey::derive(&AgentKey::new(source_agent, &[0x55; 32])?, &identity)?;
    Ok((identity, canary, key))
}

pub fn eapol_key(version: u8, replay: u64, acknowledgement: bool) -> TestResult<Vec<u8>> {
    let mut body = vec![0_u8; 95];
    *body.first_mut().ok_or("missing descriptor type")? = 2;
    let info = 2 | (1 << 3) | if acknowledgement { 1 << 7 } else { 1 << 8 };
    body.get_mut(1..3)
        .ok_or("missing key-information field")?
        .copy_from_slice(&u16::to_be_bytes(info));
    body.get_mut(3..5)
        .ok_or("missing key-length field")?
        .copy_from_slice(&16_u16.to_be_bytes());
    body.get_mut(5..13)
        .ok_or("missing replay-counter field")?
        .copy_from_slice(&replay.to_be_bytes());
    body.get_mut(13..45)
        .ok_or("missing nonce field")?
        .fill(0x11);
    let mut output = Vec::with_capacity(99);
    output.extend_from_slice(&[version, 3]);
    output.extend_from_slice(&u16::try_from(body.len()).unwrap_or(u16::MAX).to_be_bytes());
    output.extend_from_slice(&body);
    Ok(output)
}

pub fn dcbx_profile() -> TestResult<DcbxProfile> {
    Ok(DcbxProfile::new(
        b"Audit0",
        4,
        DcbxEts::new(
            true,
            false,
            8,
            [0, 1, 2, 3, 4, 5, 6, 7],
            [25, 25, 25, 25, 0, 0, 0, 0],
            [
                DcbxTsa::Strict,
                DcbxTsa::EnhancedTransmissionSelection,
                DcbxTsa::CreditBasedShaper,
                DcbxTsa::VendorSpecific,
                DcbxTsa::Strict,
                DcbxTsa::Strict,
                DcbxTsa::Strict,
                DcbxTsa::Strict,
            ],
        )?,
        DcbxPfc::new(true, true, 8, 0x0c)?,
        vec![
            DcbxApplication::new(3, DcbxApplicationSelector::EtherType, 0x8906)?,
            DcbxApplication::new(4, DcbxApplicationSelector::TcpOrSctp, 3260)?,
        ],
    )?)
}
