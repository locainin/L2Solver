use std::error::Error;

use l2_canary::{
    AgentId, AgentKey, Canary, CanaryIdentity, DecodeError, ID_LEN, KeyError, MIN_KEY_LEN,
    NONCE_LEN, RunId, SessionKey, UnverifiedCanary, VerifiedCanary, encode,
};

pub type TestResult<T = ()> = Result<T, Box<dyn Error>>;

pub const RUN_ID: [u8; ID_LEN] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];
pub const SOURCE_ID: [u8; ID_LEN] = [
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];
pub const DESTINATION_ID: [u8; ID_LEN] = [
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
];
pub const NONCE: [u8; NONCE_LEN] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];

pub fn key_for(value: &Canary) -> Result<SessionKey, KeyError> {
    let agent_key = AgentKey::new(value.source_agent_id(), &[0x5a; MIN_KEY_LEN])?;
    SessionKey::derive(&agent_key, &value.identity())
}

pub fn verify(input: &[u8], key: &SessionKey) -> Result<Canary, DecodeError> {
    l2_canary::verify(UnverifiedCanary::new(input), key).map(VerifiedCanary::into_canary)
}

pub fn verified(value: &Canary) -> TestResult<VerifiedCanary> {
    let key = key_for(value)?;
    let wire = encode(value, &key)?;
    Ok(l2_canary::verify(UnverifiedCanary::new(&wire), &key)?)
}

pub fn canary_with_run(run_id: [u8; ID_LEN], sequence: u64) -> TestResult<Canary> {
    let identity = CanaryIdentity::new(
        RunId::from_recorded(run_id)?,
        AgentId::new(SOURCE_ID)?,
        AgentId::new(DESTINATION_ID)?,
    )?;
    Ok(Canary::new(identity, sequence, NONCE)?)
}

pub fn sample_canary() -> TestResult<Canary> {
    canary_with_run(RUN_ID, 0x0102_0304_0506_0708)
}

pub fn canary_with_byte(byte: u8, sequence: u64) -> TestResult<Canary> {
    let mut run_id = RUN_ID;
    if let Some(first) = run_id.first_mut() {
        *first = byte;
    }
    canary_with_run(run_id, sequence)
}

pub fn canary_with_index(index: u16, sequence: u64) -> TestResult<Canary> {
    let mut run_id = RUN_ID;
    if let Some(bytes) = run_id.get_mut(..2) {
        bytes.copy_from_slice(&index.to_be_bytes());
    }
    canary_with_run(run_id, sequence)
}
