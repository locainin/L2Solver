use l2_canary::{
    AgentId, AgentKey, Canary, CanaryIdentity, DecodeError, ETHER_TYPE, ID_LEN, KeyError,
    MAX_KEY_LEN, MIN_KEY_LEN, RunId, SessionKey, TAG_LEN, UnverifiedCanary, VERSION,
    VerifiedCanary, WIRE_LEN, encode,
};
use sha2::{Digest, Sha256};

use super::support::{SOURCE_ID, TestResult, canary_with_byte, key_for, sample_canary, verify};

fn verify_for(
    input: &[u8],
    key: &SessionKey,
    expected: &CanaryIdentity,
) -> Result<Canary, DecodeError> {
    l2_canary::verify_for(UnverifiedCanary::new(input), key, expected)
        .map(VerifiedCanary::into_canary)
}

#[test]
fn preserves_big_endian_wire_shape_and_digest() -> TestResult {
    let value = sample_canary()?;
    let key = key_for(&value)?;
    let wire = encode(&value, &key)?;

    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(wire.first().copied(), Some(VERSION));
    assert_eq!(ETHER_TYPE, 0x88b5);
    assert_eq!(
        wire.get(49..57),
        Some(value.sequence().to_be_bytes().as_slice())
    );
    assert_eq!(TAG_LEN, 32);
    let verified = l2_canary::verify(UnverifiedCanary::new(&wire), &key)?;
    assert_eq!(verified.into_canary(), value);
    assert_eq!(
        verified.wire_sha256(),
        <[u8; 32]>::from(Sha256::digest(wire))
    );
    Ok(())
}

#[test]
fn golden_wire_bytes_remain_stable() -> TestResult {
    let value = sample_canary()?;
    let key = key_for(&value)?;
    let expected_wire = [
        0x01, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
        0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
        0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b,
        0x2c, 0x2d, 0x2e, 0x2f, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0xa0, 0xa1, 0xa2,
        0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf, 0xd8, 0x86,
        0x06, 0xcd, 0xba, 0xff, 0x54, 0xf2, 0x7e, 0xcb, 0xc2, 0xf2, 0x7c, 0x26, 0xdd, 0x62, 0x32,
        0x62, 0xcf, 0x8c, 0x79, 0xaf, 0x31, 0x71, 0x7c, 0x85, 0x80, 0xb8, 0x1e, 0x1d, 0xc1, 0x11,
    ];
    let wire = encode(&value, &key)?;
    assert_eq!(wire, expected_wire);
    assert_eq!(wire.len(), WIRE_LEN);
    Ok(())
}

#[test]
fn rejects_truncated_trailing_and_bad_version_wires() -> TestResult {
    let value = sample_canary()?;
    let key = key_for(&value)?;
    let wire = encode(&value, &key)?;

    for length in 0..WIRE_LEN {
        let Some(prefix) = wire.get(..length) else {
            continue;
        };
        assert_eq!(
            verify(prefix, &key),
            Err(DecodeError::Truncated {
                needed: WIRE_LEN,
                available: length,
            })
        );
    }

    let mut trailing = wire.to_vec();
    trailing.push(0);
    assert_eq!(
        verify(&trailing, &key),
        Err(DecodeError::TrailingBytes {
            expected: WIRE_LEN,
            actual: WIRE_LEN + 1,
        })
    );

    let mut unknown_version = wire;
    if let Some(version) = unknown_version.first_mut() {
        *version = VERSION.wrapping_add(1);
    }
    assert_eq!(
        verify(&unknown_version, &key),
        Err(DecodeError::UnsupportedVersion {
            value: VERSION.wrapping_add(1),
        })
    );

    for length in 0..=WIRE_LEN + 2 {
        let mut input = wire.to_vec();
        input.truncate(length);
        assert!(
            std::panic::catch_unwind(|| verify(&input, &key)).is_ok(),
            "verification panicked at {length} bytes"
        );
    }
    Ok(())
}

#[test]
fn rejects_tampered_fields_and_wrong_keys() -> TestResult {
    let value = sample_canary()?;
    let key = key_for(&value)?;
    let wire = encode(&value, &key)?;

    for offset in [1_usize, 17, 33, 49, 57] {
        let mut tampered = wire;
        if let Some(byte) = tampered.get_mut(offset) {
            *byte ^= 0x80;
        }
        assert_eq!(verify(&tampered, &key), Err(DecodeError::InvalidTag));
    }
    for offset in 73..WIRE_LEN {
        let mut tampered = wire;
        if let Some(byte) = tampered.get_mut(offset) {
            *byte ^= 0x01;
        }
        assert_eq!(verify(&tampered, &key), Err(DecodeError::InvalidTag));
    }

    let wrong_agent_key = AgentKey::new(AgentId::new(SOURCE_ID)?, &[0xa5; MIN_KEY_LEN])?;
    let wrong_key = SessionKey::derive(&wrong_agent_key, &value.identity())?;
    assert_eq!(verify(&wire, &wrong_key), Err(DecodeError::InvalidTag));
    let wrong_run = canary_with_byte(1, value.sequence())?;
    let wrong_run_key = key_for(&wrong_run)?;
    assert_eq!(
        verify(&encode(&wrong_run, &wrong_run_key)?, &key),
        Err(DecodeError::InvalidTag)
    );
    assert_eq!(
        verify(&encode(&value, &wrong_key)?, &key),
        Err(DecodeError::InvalidTag)
    );
    Ok(())
}

#[test]
fn key_length_and_scope_constraints() -> TestResult {
    let source = AgentId::new(SOURCE_ID)?;
    assert!(matches!(
        AgentKey::new(source, &[0; MIN_KEY_LEN - 1]),
        Err(KeyError::TooShort { length, min })
            if length == MIN_KEY_LEN - 1 && min == MIN_KEY_LEN
    ));
    assert!(AgentKey::new(source, &[0; MIN_KEY_LEN]).is_ok());
    assert!(AgentKey::new(source, &[0; MAX_KEY_LEN]).is_ok());
    assert!(matches!(
        AgentKey::new(source, &[0; MAX_KEY_LEN + 1]),
        Err(KeyError::TooLong { length, max })
            if length == MAX_KEY_LEN + 1 && max == MAX_KEY_LEN
    ));

    let value = sample_canary()?;
    let other_agent = AgentKey::new(AgentId::new([0x44; ID_LEN])?, &[0x5a; MIN_KEY_LEN])?;
    assert_eq!(
        SessionKey::derive(&other_agent, &value.identity()).err(),
        Some(KeyError::AgentKeyMismatch)
    );

    let key = key_for(&value)?;
    let mut diff_dst = value.destination_agent_id().bytes();
    if let Some(first) = diff_dst.first_mut() {
        *first ^= 1;
    }
    let other_dir = Canary::new(
        CanaryIdentity::new(
            value.run_id(),
            value.source_agent_id(),
            AgentId::new(diff_dst)?,
        )?,
        value.sequence(),
        value.nonce(),
    )?;
    assert_eq!(encode(&other_dir, &key), Err(KeyError::DestinationMismatch));
    Ok(())
}

#[test]
fn verify_for_rejects_wrong_identity_context() -> TestResult {
    let value = sample_canary()?;
    let key = key_for(&value)?;
    let wire = encode(&value, &key)?;

    let mut wrong_run = value.run_id().into_bytes();
    if let Some(first) = wrong_run.first_mut() {
        *first ^= 1;
    }
    let wrong_run_id = CanaryIdentity::new(
        RunId::from_recorded(wrong_run)?,
        value.source_agent_id(),
        value.destination_agent_id(),
    )?;
    assert_eq!(
        verify_for(&wire, &key, &wrong_run_id),
        Err(DecodeError::UnexpectedRun)
    );

    let mut wrong_src = value.source_agent_id().bytes();
    if let Some(first) = wrong_src.first_mut() {
        *first ^= 1;
    }
    let wrong_src_id = CanaryIdentity::new(
        value.run_id(),
        AgentId::new(wrong_src)?,
        value.destination_agent_id(),
    )?;
    assert_eq!(
        verify_for(&wire, &key, &wrong_src_id),
        Err(DecodeError::UnexpectedSourceAgent)
    );

    let mut wrong_dst = value.destination_agent_id().bytes();
    if let Some(first) = wrong_dst.first_mut() {
        *first ^= 1;
    }
    let wrong_dst_id = CanaryIdentity::new(
        value.run_id(),
        value.source_agent_id(),
        AgentId::new(wrong_dst)?,
    )?;
    assert_eq!(
        verify_for(&wire, &key, &wrong_dst_id),
        Err(DecodeError::UnexpectedDestinationAgent)
    );
    Ok(())
}
