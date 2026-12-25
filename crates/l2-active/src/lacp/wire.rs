//! IEEE 802.1AX LACPDU encoding and peer-claim decoding

use l2_core::MacAddress;
use l2_core::{EthernetFrame, FrameField};

use super::{LacpClaim, LacpError, LacpParticipant, LacpState, LacpSystem};

const SLOW_PROTOCOLS_ETHERTYPE: u16 = 0x8809;
const SLOW_PROTOCOLS_GROUP: [u8; 6] = [0x01, 0x80, 0xc2, 0, 0, 0x02];
const LACP_SUBTYPE: u8 = 1;
const LACP_VERSION: u8 = 1;
const LACP_PAYLOAD_LEN: usize = 110;
pub(super) const LACP_FRAME_LEN: usize = 124;

pub(super) fn encode(
    source: MacAddress,
    actor: LacpParticipant,
    partner: LacpParticipant,
    collector_max_delay: u16,
) -> Result<[u8; LACP_FRAME_LEN], LacpError> {
    // Twelve Collector-reserved bytes, a two-byte Terminator, and 48 reserved bytes stay zeroed
    let mut payload = [0_u8; LACP_PAYLOAD_LEN];
    payload[..2].copy_from_slice(&[LACP_SUBTYPE, LACP_VERSION]);
    payload[2..22].copy_from_slice(&encode_participant(1, actor));
    payload[22..42].copy_from_slice(&encode_participant(2, partner));
    // IEEE 802.1AX Collector TLV: type (3), length (16), 2-byte Collector_Max_Delay, 12 reserved zero bytes
    payload[42..44].copy_from_slice(&[3, 16]);
    payload[44..46].copy_from_slice(&collector_max_delay.to_be_bytes());
    let ethernet = EthernetFrame {
        destination: SLOW_PROTOCOLS_GROUP,
        source: source.bytes(),
        vlan_tags: l2_core::VlanTags::new(),
        field: FrameField::EtherType(SLOW_PROTOCOLS_ETHERTYPE),
        payload: &payload,
        padding: &[],
    };
    let mut frame = [0_u8; LACP_FRAME_LEN];
    l2_core::encode(&ethernet, &mut frame).map_err(LacpError::Encode)?;
    Ok(frame)
}

const fn encode_participant(kind: u8, participant: LacpParticipant) -> [u8; 20] {
    let [system_priority_high, system_priority_low] = participant.system_priority().to_be_bytes();
    let [mac0, mac1, mac2, mac3, mac4, mac5] = participant.system().bytes();
    let [key_high, key_low] = participant.key().to_be_bytes();
    let [port_priority_high, port_priority_low] = participant.port_priority().to_be_bytes();
    let [port_high, port_low] = participant.port().to_be_bytes();
    [
        kind,
        20,
        system_priority_high,
        system_priority_low,
        mac0,
        mac1,
        mac2,
        mac3,
        mac4,
        mac5,
        key_high,
        key_low,
        port_priority_high,
        port_priority_low,
        port_high,
        port_low,
        participant.state().raw(),
        0,
        0,
        0,
    ]
}

pub(super) fn decode(bytes: &[u8], local: MacAddress) -> Option<LacpClaim> {
    let ethernet = l2_core::decode(bytes).ok()?;
    if ethernet.field != FrameField::EtherType(SLOW_PROTOCOLS_ETHERTYPE)
        || !ethernet.vlan_tags.is_empty()
        || ethernet.destination != SLOW_PROTOCOLS_GROUP
        || ethernet.source == local.bytes()
        || ethernet.payload.len() != LACP_PAYLOAD_LEN
        || ethernet.payload.get(..2)? != [LACP_SUBTYPE, LACP_VERSION]
    {
        return None;
    }
    let source = MacAddress::new(ethernet.source).ok()?;
    let actor = decode_actor(ethernet.payload.get(2..22)?)?;
    let partner = decode_partner(ethernet.payload.get(22..42)?)?;
    // Collector TLV header (type 3, len 16) plus 12 reserved zero bytes at offsets 46..58
    if ethernet.payload.get(42..44)? != [3, 16]
        || ethernet.payload.get(46..58)?.iter().any(|byte| *byte != 0)
        || !valid_trailing_tlvs(ethernet.payload.get(58..)?)
    {
        return None;
    }
    let collector_max_delay = u16::from_be_bytes(ethernet.payload.get(44..46)?.try_into().ok()?);
    Some(LacpClaim {
        source,
        actor,
        partner,
        collector_max_delay,
    })
}

fn decode_actor(input: &[u8]) -> Option<LacpParticipant> {
    if input.get(..2)? != [1, 20] || input.get(17..20)?.iter().any(|byte| *byte != 0) {
        return None;
    }
    LacpParticipant::new(
        u16::from_be_bytes(input.get(2..4)?.try_into().ok()?),
        MacAddress::new(input.get(4..10)?.try_into().ok()?).ok()?,
        u16::from_be_bytes(input.get(10..12)?.try_into().ok()?),
        u16::from_be_bytes(input.get(12..14)?.try_into().ok()?),
        u16::from_be_bytes(input.get(14..16)?.try_into().ok()?),
        LacpState(*input.get(16)?),
    )
    .ok()
}

// IEEE 802.1AX switches in initial/Defaulted state send all-zero Partner TLVs before syncing
fn decode_partner(input: &[u8]) -> Option<LacpParticipant> {
    if input.get(..2)? != [2, 20] || input.get(17..20)?.iter().any(|byte| *byte != 0) {
        return None;
    }
    let system = LacpSystem::from_wire_partner(input.get(4..10)?.try_into().ok()?)?;
    Some(LacpParticipant::from_decoded_partner(
        u16::from_be_bytes(input.get(2..4)?.try_into().ok()?),
        system,
        u16::from_be_bytes(input.get(10..12)?.try_into().ok()?),
        u16::from_be_bytes(input.get(12..14)?.try_into().ok()?),
        u16::from_be_bytes(input.get(14..16)?.try_into().ok()?),
        LacpState(*input.get(16)?),
    ))
}

// Accept optional vendor/extension TLVs followed by the IEEE 802.1AX Terminator TLV (type 0, len 0)
fn valid_trailing_tlvs(tail: &[u8]) -> bool {
    let mut cursor = 0_usize;
    while let Some(&[kind, length]) = tail.get(cursor..cursor + 2) {
        if kind == 0 {
            return length == 0;
        }
        let tlv_len = usize::from(length);
        if tlv_len < 2 {
            return false;
        }
        let Some(next) = cursor.checked_add(tlv_len) else {
            return false;
        };
        if next > tail.len() {
            return false;
        }
        cursor = next;
    }
    false
}
