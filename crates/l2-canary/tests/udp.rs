use std::{
    error::Error,
    net::{Ipv4Addr, SocketAddrV4},
};

use hmac::{Hmac, Mac};
use l2_canary::{
    AgentId, AgentKey, Canary, CanaryError, CanaryIdentity, DecodeError, ETHER_TYPE, ID_LEN,
    KeyError, MIN_KEY_LEN, NONCE_LEN, RunId, SessionKey, TAG_LEN, UDP_VERSION, UDP_WIRE_LEN,
    UdpMarker, UnverifiedCanary, encode, encode_udp, verify, verify_udp,
};
use sha2::Sha256;

type TestResult = Result<(), Box<dyn Error>>;

const RUN: [u8; ID_LEN] = [
    0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
];
const SOURCE: [u8; ID_LEN] = [
    0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
];
const DESTINATION: [u8; ID_LEN] = [
    0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf,
];
const NONCE: [u8; NONCE_LEN] = [
    0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb, 0xec, 0xed, 0xee, 0xef,
];

fn identity() -> Result<CanaryIdentity, Box<dyn Error>> {
    Ok(CanaryIdentity::new(
        RunId::from_recorded(RUN)?,
        AgentId::new(SOURCE)?,
        AgentId::new(DESTINATION)?,
    )?)
}

fn canary(sequence: u64, nonce: [u8; NONCE_LEN]) -> Result<Canary, Box<dyn Error>> {
    Ok(Canary::new(identity()?, sequence, nonce)?)
}

fn marker() -> Result<UdpMarker, Box<dyn Error>> {
    Ok(UdpMarker::new(
        canary(0x0102_0304_0506_0708, NONCE)?,
        SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 0x1234),
        SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 2), 0xabcd),
    ))
}

fn key(secret: u8) -> Result<SessionKey, Box<dyn Error>> {
    let agent = AgentKey::new(AgentId::new(SOURCE)?, &[secret; MIN_KEY_LEN])?;
    Ok(SessionKey::derive(&agent, &identity()?)?)
}

// Independently derive the fixed test key to exercise cross-domain transcripts
fn test_session_key() -> Result<[u8; TAG_LEN], Box<dyn Error>> {
    let mut mac = Hmac::<Sha256>::new_from_slice(&[0x5a; MIN_KEY_LEN])?;
    mac.update(b"l2solver:l2-canary-session-key:v1");
    mac.update(&RUN);
    mac.update(&SOURCE);
    mac.update(&DESTINATION);
    Ok(mac.finalize().into_bytes().into())
}

fn test_tag(
    domain: &[u8],
    protocol: &[u8],
    header: &[u8],
) -> Result<[u8; TAG_LEN], Box<dyn Error>> {
    let mut mac = Hmac::<Sha256>::new_from_slice(&test_session_key()?)?;
    mac.update(domain);
    mac.update(protocol);
    mac.update(header);
    Ok(mac.finalize().into_bytes().into())
}

#[test]
fn round_trip() -> TestResult {
    let value = marker()?;
    let key = key(0x5a)?;
    let wire = encode_udp(&value, &key)?;
    let verified = verify_udp(&wire, &key)?;

    assert_eq!(verified.as_marker(), &value);
    assert_eq!(verified.into_marker(), value);
    assert_eq!(value.canary(), canary(0x0102_0304_0506_0708, NONCE)?);
    assert_eq!(
        value.source(),
        SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 0x1234)
    );
    assert_eq!(
        value.destination(),
        SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 2), 0xabcd)
    );
    Ok(())
}

#[test]
fn golden_wire() -> TestResult {
    // This fixture was calculated independently with Python's hmac and hashlib
    let expected = [
        0x01, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
        0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c,
        0x9d, 0x9e, 0x9f, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb,
        0xcc, 0xcd, 0xce, 0xcf, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0xe0, 0xe1, 0xe2,
        0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb, 0xec, 0xed, 0xee, 0xef, 0xc0, 0x00,
        0x02, 0x01, 0xc6, 0x33, 0x64, 0x02, 0x12, 0x34, 0xab, 0xcd, 0x80, 0x27, 0xf3, 0x53, 0xbd,
        0x11, 0x24, 0x5c, 0xc6, 0x9f, 0x94, 0x9b, 0x1a, 0x55, 0xdb, 0x04, 0xcc, 0x2e, 0x2f, 0xff,
        0x88, 0xaa, 0x97, 0x1a, 0x2b, 0x92, 0x57, 0xb0, 0x25, 0xd4, 0x6c, 0x91,
    ];
    let key = key(0x5a)?;
    assert_eq!(UDP_VERSION, 1);
    assert_eq!(UDP_WIRE_LEN, 117);
    assert_eq!(encode_udp(&marker()?, &key)?, expected);
    assert_eq!(verify_udp(&expected, &key)?.into_marker(), marker()?);
    Ok(())
}

#[test]
fn wrong_key() -> TestResult {
    let wire = encode_udp(&marker()?, &key(0x5a)?)?;
    assert_eq!(verify_udp(&wire, &key(0xa5)?), Err(DecodeError::InvalidTag));
    Ok(())
}

#[test]
fn tamper_fields() -> TestResult {
    let key = key(0x5a)?;
    let wire = encode_udp(&marker()?, &key)?;

    // Every identity, sequence, nonce, address, port and tag byte must be bound
    for offset in 1..wire.len() {
        let mut altered = wire;
        let byte = altered.get_mut(offset).ok_or("missing test byte")?;
        *byte ^= 0x80;
        assert_eq!(
            verify_udp(&altered, &key),
            Err(DecodeError::InvalidTag),
            "byte {offset}"
        );
    }
    let mut altered = wire;
    *altered.first_mut().ok_or("missing version")? = 0xff;
    assert_eq!(
        verify_udp(&altered, &key),
        Err(DecodeError::UnsupportedVersion { value: 0xff })
    );
    Ok(())
}

#[test]
fn cross_domain() -> TestResult {
    let value = marker()?;
    let key = key(0x5a)?;
    let mut udp = encode_udp(&value, &key)?;
    let udp_header_len = UDP_WIRE_LEN - TAG_LEN;
    let udp_header = udp.get(..udp_header_len).ok_or("missing UDP header")?;
    let ethernet_tag = test_tag(
        l2_canary::DOMAIN_SEPARATOR,
        &ETHER_TYPE.to_be_bytes(),
        udp_header,
    )?;
    udp.get_mut(udp_header_len..)
        .ok_or("missing UDP tag")?
        .copy_from_slice(&ethernet_tag);
    assert_eq!(verify_udp(&udp, &key), Err(DecodeError::InvalidTag));

    let mut ethernet = encode(&value.canary(), &key)?;
    let ethernet_header_len = ethernet.len() - TAG_LEN;
    let ethernet_header = ethernet
        .get(..ethernet_header_len)
        .ok_or("missing Ethernet header")?;
    let udp_tag = test_tag(b"l2solver:udp-marker", &[17], ethernet_header)?;
    ethernet
        .get_mut(ethernet_header_len..)
        .ok_or("missing Ethernet tag")?
        .copy_from_slice(&udp_tag);
    assert_eq!(
        verify(UnverifiedCanary::new(&ethernet), &key),
        Err(DecodeError::InvalidTag)
    );
    Ok(())
}

#[test]
fn lengths() -> TestResult {
    let key = key(0x5a)?;
    let wire = encode_udp(&marker()?, &key)?;
    for length in 0..UDP_WIRE_LEN {
        let prefix = wire.get(..length).ok_or("missing prefix")?;
        assert_eq!(
            verify_udp(prefix, &key),
            Err(DecodeError::Truncated {
                needed: UDP_WIRE_LEN,
                available: length
            })
        );
    }
    for suffix in [1, 32, 1024] {
        let mut extended = wire.to_vec();
        extended.resize(UDP_WIRE_LEN + suffix, 0);
        assert_eq!(
            verify_udp(&extended, &key),
            Err(DecodeError::TrailingBytes {
                expected: UDP_WIRE_LEN,
                actual: UDP_WIRE_LEN + suffix
            })
        );
    }
    Ok(())
}

#[test]
fn sequence_nonce() -> TestResult {
    let key = key(0x5a)?;
    let original = marker()?;
    let next = UdpMarker::new(
        canary(original.canary().sequence() + 1, NONCE)?,
        original.source(),
        original.destination(),
    );
    let other_nonce = UdpMarker::new(
        canary(original.canary().sequence(), [0xff; NONCE_LEN])?,
        original.source(),
        original.destination(),
    );
    let wire = encode_udp(&original, &key)?;
    let next_wire = encode_udp(&next, &key)?;
    let nonce_wire = encode_udp(&other_nonce, &key)?;

    // Authentication alone is stateless, so repeated bytes still verify
    let first = verify_udp(&wire, &key)?;
    assert_eq!(first, verify_udp(&wire, &key)?);
    assert_ne!(first, verify_udp(&next_wire, &key)?);
    assert_ne!(first, verify_udp(&nonce_wire, &key)?);
    assert_ne!(wire, next_wire);
    assert_ne!(wire, nonce_wire);
    assert_eq!(
        Canary::new(identity()?, 0, NONCE),
        Err(CanaryError::ZeroSequence)
    );
    Ok(())
}

#[test]
fn boundaries() -> TestResult {
    let identity = CanaryIdentity::new(
        RunId::from_recorded([0x80; ID_LEN])?,
        AgentId::new([0xff; ID_LEN])?,
        AgentId::new([0x80; ID_LEN])?,
    )?;
    let agent = AgentKey::new(identity.source_agent_id(), &[0xff; MIN_KEY_LEN])?;
    let key = SessionKey::derive(&agent, &identity)?;
    for (sequence, source_port, destination_port) in [(1, 0, u16::MAX), (u64::MAX, u16::MAX, 0)] {
        let canary = Canary::new(identity, sequence, [0xff; NONCE_LEN])?;
        let marker = UdpMarker::new(
            canary,
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, source_port),
            SocketAddrV4::new(Ipv4Addr::BROADCAST, destination_port),
        );
        assert_eq!(
            verify_udp(&encode_udp(&marker, &key)?, &key)?.into_marker(),
            marker
        );
    }
    Ok(())
}

#[test]
fn key_scope() -> TestResult {
    let key = key(0x5a)?;
    let value = marker()?;
    let run = value.canary().run_id();
    let source = value.canary().source_agent_id();
    let destination = value.canary().destination_agent_id();
    let cases = [
        (
            CanaryIdentity::new(RunId::from_recorded([9; ID_LEN])?, source, destination)?,
            KeyError::RunMismatch,
        ),
        (
            CanaryIdentity::new(run, AgentId::new([9; ID_LEN])?, destination)?,
            KeyError::SourceMismatch,
        ),
        (
            CanaryIdentity::new(run, source, AgentId::new([9; ID_LEN])?)?,
            KeyError::DestinationMismatch,
        ),
    ];
    for (identity, error) in cases {
        let canary = Canary::new(identity, 1, NONCE)?;
        let marker = UdpMarker::new(canary, value.source(), value.destination());
        assert_eq!(encode_udp(&marker, &key), Err(error));
    }
    Ok(())
}

#[test]
fn signed_invalid_fields() -> TestResult {
    let key = key(0x5a)?;
    let original = encode_udp(&marker()?, &key)?;
    let header_len = UDP_WIRE_LEN - TAG_LEN;
    let cases = [
        (1..17, vec![0; ID_LEN], DecodeError::ZeroRunId),
        (17..33, vec![0; ID_LEN], DecodeError::ZeroAgentId),
        (33..49, vec![0; ID_LEN], DecodeError::ZeroAgentId),
        (33..49, SOURCE.to_vec(), DecodeError::SameAgent),
        (49..57, vec![0; 8], DecodeError::ZeroSequence),
        (1..17, vec![9; ID_LEN], DecodeError::UnexpectedRun),
        (17..33, vec![9; ID_LEN], DecodeError::UnexpectedSourceAgent),
        (
            33..49,
            vec![9; ID_LEN],
            DecodeError::UnexpectedDestinationAgent,
        ),
    ];

    // Even correctly signed malformed fields must not become checked values
    for (range, replacement, expected) in cases {
        let mut wire = original;
        wire.get_mut(range)
            .ok_or("missing test field")?
            .copy_from_slice(&replacement);
        let header = wire.get(..header_len).ok_or("missing header")?;
        let tag = test_tag(b"l2solver:udp-marker", &[17], header)?;
        wire.get_mut(header_len..)
            .ok_or("missing tag")?
            .copy_from_slice(&tag);
        assert_eq!(verify_udp(&wire, &key), Err(expected));
    }
    Ok(())
}
