use l2_core::{EthernetFrame, FrameField, decode};
use l2_discovery::{FingerprintStatus, IdentityRole, Protocol, discover};
use std::error::Error;

// This packet has an independently checked odd-length checksum
const CDP: &[u8] = &[
    2, 0x78, 0xe6, 0xbe, 0, 1, 0, 0x0c, b's', b'w', b'i', b't', b'c', b'h', b'-', b'a', 0, 3, 0,
    0x0b, b'G', b'i', b'1', b'/', b'0', b'/', b'1',
];
const SNAP: &[u8] = &[0xaa, 0xaa, 3, 0, 0, 0x0c, 0x20, 0];

fn hex(value: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let (pairs, remainder) = value.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err("hex fixture has an odd length".into());
    }
    pairs
        .iter()
        .map(|pair| Ok(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?))
        .collect()
}

fn payload(body: &[u8]) -> Vec<u8> {
    [SNAP, body].concat()
}

fn ethernet(body: &[u8], tags: &[(u16, u16)], padding: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let payload = payload(body);
    // Passive capture does not impose active-session source or destination rules
    let mut bytes = vec![0xff; 6];
    bytes.extend_from_slice(&[0; 6]);
    for (tpid, tci) in tags {
        bytes.extend_from_slice(&tpid.to_be_bytes());
        bytes.extend_from_slice(&tci.to_be_bytes());
    }
    bytes.extend_from_slice(&u16::try_from(payload.len())?.to_be_bytes());
    bytes.extend_from_slice(&payload);
    bytes.extend_from_slice(padding);
    Ok(bytes)
}

fn check(body: &[u8], expected: FingerprintStatus) -> Result<(), Box<dyn Error>> {
    let bytes = ethernet(body, &[], &[])?;
    let frame = decode(&bytes)?;
    let result = discover(&frame).ok_or("missing CDP fingerprint")?;
    assert_eq!(result.fingerprint.protocol, Protocol::Cdp);
    assert_eq!(result.fingerprint.status, expected, "body {body:02x?}");
    assert_eq!(
        result.identity.is_some(),
        expected == FingerprintStatus::Observed
    );
    Ok(())
}

#[test]
fn valid_versions() -> Result<(), Box<dyn Error>> {
    check(CDP, FingerprintStatus::Observed)?;
    check(
        &hex("0101e8350001000c7377697463682d610003000b4769312f302f31")?,
        FingerprintStatus::Observed,
    )?;
    // The high odd byte uses CDP's signed checksum rule
    check(
        &hex("027899930001000664650003000580")?,
        FingerprintStatus::Observed,
    )?;
    check(
        &hex("027898930001000664650003000580")?,
        FingerprintStatus::Malformed,
    )
}

#[test]
fn snap_only_and_short_header() -> Result<(), Box<dyn Error>> {
    for end in 0..4 {
        check(
            CDP.get(..end).ok_or("missing prefix")?,
            FingerprintStatus::Truncated,
        )?;
    }
    Ok(())
}

#[test]
fn corrupt_and_unsupported() -> Result<(), Box<dyn Error>> {
    let mut corrupt = CDP.to_vec();
    *corrupt.last_mut().ok_or("missing CDP byte")? ^= 1;
    check(&corrupt, FingerprintStatus::Malformed)?;
    check(
        &hex("037898920001000664650003000581")?,
        FingerprintStatus::Unsupported,
    )
}

#[test]
fn malformed_and_incomplete_tlvs() -> Result<(), Box<dyn Error>> {
    for (value, status) in [
        (
            "0278e6c7000100037377697463682d610003000b4769312f302f31",
            FingerprintStatus::Malformed,
        ),
        ("0278fd8700", FingerprintStatus::Truncated),
        ("0278bc3a0001000a4142", FingerprintStatus::Truncated),
    ] {
        check(&hex(value)?, status)?;
    }
    Ok(())
}

#[test]
fn unaccepted_identities() -> Result<(), Box<dyn Error>> {
    // These checksum-valid packets fail the codec's identity selection rules
    for value in [
        "027878fc0001000c7377697463682d610001000c7377697463682d610003000b4769312f302f31",
        "02788fc50001000c7377697463682d61",
        "0278547c000100040003000b4769312f302f31",
    ] {
        check(&hex(value)?, FingerprintStatus::Unsupported)?;
    }
    Ok(())
}

#[test]
fn tags_padding_and_addresses() -> Result<(), Box<dyn Error>> {
    for tags in [
        &[][..],
        &[(0x8100, 20)][..],
        &[(0x88a8, 100), (0x8100, 20)][..],
    ] {
        let bytes = ethernet(CDP, tags, &[0xff; 12])?;
        let frame = decode(&bytes)?;
        assert_eq!(frame.vlan_tags.len(), tags.len());
        assert_eq!(frame.padding, &[0xff; 12]);
        let result = discover(&frame).ok_or("missing CDP discovery")?;
        assert_eq!(result.fingerprint.status, FingerprintStatus::Observed);
        let identity = result.identity.ok_or("missing outer identity")?;
        assert_eq!(identity.role, IdentityRole::ControlPlaneParticipant);
        assert_eq!(identity.source_mac, [0; 6]);
    }
    Ok(())
}

#[test]
fn inconsistent_length() -> Result<(), Box<dyn Error>> {
    let payload = payload(CDP);
    let length = u16::try_from(payload.len())?;
    for (declared, expected) in [
        (length + 1, FingerprintStatus::Truncated),
        (length - 1, FingerprintStatus::Malformed),
        (1_501, FingerprintStatus::Malformed),
    ] {
        let frame = EthernetFrame {
            destination: [0xff; 6],
            source: [0; 6],
            vlan_tags: Vec::new(),
            field: FrameField::Length(declared),
            payload: &payload,
            padding: &[],
        };
        let result = discover(&frame).ok_or("missing CDP fingerprint")?;
        assert_eq!(result.fingerprint.status, expected);
        assert_eq!(result.identity, None);
    }
    Ok(())
}

#[test]
fn captured_prefixes() -> Result<(), Box<dyn Error>> {
    let payload = payload(CDP);
    let declared = u16::try_from(payload.len())?;
    for end in SNAP.len()..payload.len() {
        let frame = EthernetFrame {
            destination: [0xff; 6],
            source: [0; 6],
            vlan_tags: Vec::new(),
            field: FrameField::Length(declared),
            payload: payload.get(..end).ok_or("missing prefix")?,
            padding: &[],
        };
        let result = discover(&frame).ok_or("missing CDP fingerprint")?;
        assert_eq!(result.fingerprint.status, FingerprintStatus::Truncated);
        assert_eq!(result.identity, None);
    }
    Ok(())
}
