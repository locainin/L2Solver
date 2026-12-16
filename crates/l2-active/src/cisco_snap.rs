//! Recognize the explicitly selected untagged Cisco multicast profile

use l2_core::FrameField;

pub const CISCO_MULTICAST: [u8; 6] = [1, 0, 0x0c, 0xcc, 0xcc, 0xcc];
const SNAP_LENGTH: usize = 8;
const ETHERNET_LENGTH: usize = 14;

pub enum Candidate<'a> {
    Payload { source: [u8; 6], bytes: &'a [u8] },
    MalformedEnvelope,
}

pub fn classify(frame: &[u8], protocol: u16) -> Option<Candidate<'_>> {
    let [high, low] = protocol.to_be_bytes();
    let expected_snap = [0xaa, 0xaa, 3, 0, 0, 0x0c, high, low];
    if let Ok(ethernet) = l2_core::decode(frame) {
        if ethernet.destination != CISCO_MULTICAST
            || !ethernet.vlan_tags.is_empty()
            || !matches!(ethernet.field, FrameField::Length(_))
        {
            return None;
        }
        let bytes = ethernet.payload.strip_prefix(&expected_snap)?;
        Some(Candidate::Payload {
            source: ethernet.source,
            bytes,
        })
    } else {
        malformed_source(frame, protocol).map(|_| Candidate::MalformedEnvelope)
    }
}

pub fn malformed_source(frame: &[u8], protocol: u16) -> Option<[u8; 6]> {
    let [high, low] = protocol.to_be_bytes();
    let expected_snap = [0xaa, 0xaa, 3, 0, 0, 0x0c, high, low];
    // Report a broken declared length only when its full protocol signature is in scope
    let destination = frame.get(..6)?;
    let source = <[u8; 6]>::try_from(frame.get(6..12)?).ok()?;
    let field = <[u8; 2]>::try_from(frame.get(12..14)?).ok()?;
    let declared = usize::from(u16::from_be_bytes(field));
    let snap = frame.get(ETHERNET_LENGTH..ETHERNET_LENGTH + SNAP_LENGTH)?;
    (destination == CISCO_MULTICAST
        && (SNAP_LENGTH..=1500).contains(&declared)
        && snap == expected_snap)
        .then_some(source)
}

/// Append one Cisco 16-bit type/total-length TLV header and value to `buffer`
pub fn push_tlv_u16(buffer: &mut Vec<u8>, kind: u16, value: &[u8]) -> bool {
    let Ok(length) = value
        .len()
        .checked_add(4)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or(())
    else {
        return false;
    };
    buffer.extend_from_slice(&kind.to_be_bytes());
    buffer.extend_from_slice(&length.to_be_bytes());
    buffer.extend_from_slice(value);
    true
}

pub fn valid_source(source: [u8; 6]) -> bool {
    let [first, ..] = source;
    source != [0; 6] && first & 1 == 0
}
