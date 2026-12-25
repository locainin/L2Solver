//! Canonical `PAgP` information-PDU encoding and peer-claim decoding

use l2_core::MacAddress;
use l2_core::{EthernetFrame, FrameField};

use crate::{
    cisco_snap::{self, CISCO_MULTICAST, Candidate},
    wire::ETHERNET_HEADER_LEN,
};

use super::{PagpClaim, PagpError, PagpFlags, PagpLearnCapability, PagpParticipant};

const SNAP: [u8; 8] = [0xaa, 0xaa, 3, 0, 0, 0x0c, 0x01, 0x04];
const INFO_VERSION: u8 = 1;
const INFO_HEADER_LEN: usize = 46;
const PAGP_PAYLOAD_LEN: usize = SNAP.len() + INFO_HEADER_LEN;
pub(super) const PAGP_FRAME_LEN: usize = ETHERNET_HEADER_LEN + PAGP_PAYLOAD_LEN;
const MAX_TLVS: u16 = 16;

pub(super) fn encode(
    source: MacAddress,
    flags: PagpFlags,
    local: PagpParticipant,
    partner: Option<PagpParticipant>,
    partner_count: u16,
) -> Result<[u8; PAGP_FRAME_LEN], PagpError> {
    // PAgP is carried as an IEEE 802.3 length frame followed by Cisco LLC/SNAP,
    // so the declared length covers the SNAP header and PAgP body together
    let mut payload = [0_u8; PAGP_PAYLOAD_LEN];
    payload[..8].copy_from_slice(&SNAP);
    payload[8] = INFO_VERSION;
    payload[9] = flags.raw();
    payload[10..30].copy_from_slice(&encode_participant(local));
    if let Some(peer) = partner {
        payload[30..50].copy_from_slice(&encode_participant(peer));
    }
    payload[50..52].copy_from_slice(&partner_count.to_be_bytes());
    let ethernet = EthernetFrame {
        destination: CISCO_MULTICAST,
        source: source.bytes(),
        vlan_tags: l2_core::VlanTags::new(),
        field: FrameField::Length(u16::try_from(PAGP_PAYLOAD_LEN).unwrap_or(u16::MAX)),
        payload: &payload,
        padding: &[],
    };
    let mut frame = [0_u8; PAGP_FRAME_LEN];
    l2_core::encode(&ethernet, &mut frame).map_err(PagpError::Encode)?;
    Ok(frame)
}

fn encode_participant(participant: PagpParticipant) -> [u8; 20] {
    let mut output = [0_u8; 20];
    output[..6].copy_from_slice(&participant.device_id().bytes());
    output[6] = participant.learn_capability() as u8;
    output[7] = participant.port_priority();
    output[8..12].copy_from_slice(&participant.sent_port_ifindex().to_be_bytes());
    output[12..16].copy_from_slice(&participant.group_capability().to_be_bytes());
    output[16..20].copy_from_slice(&participant.group_ifindex().to_be_bytes());
    output
}

pub(super) fn decode(
    bytes: &[u8],
    local_source: MacAddress,
    local_device: MacAddress,
) -> Option<PagpClaim> {
    let Candidate::Payload { source, bytes } = cisco_snap::classify(bytes, 0x0104)? else {
        return None;
    };
    if source == local_source.bytes() {
        return None;
    }
    let source = MacAddress::new(source).ok()?;
    let header = bytes.get(..INFO_HEADER_LEN)?;
    let &[version, flags_byte, ..] = header else {
        return None;
    };
    if version != INFO_VERSION || flags_byte & !0x07 != 0 {
        return None;
    }
    let flags = PagpFlags(flags_byte);
    let local = decode_participant(header.get(2..22)?)?;
    let partner_bytes = header.get(22..42)?;
    let partner = if partner_bytes.iter().all(|byte| *byte == 0) {
        None
    } else {
        Some(decode_participant(partner_bytes)?)
    };
    let partner_count = u16::from_be_bytes(header.get(42..44)?.try_into().ok()?);
    if partner.is_none() != (partner_count == 0)
        || partner.is_none_or(|peer| peer.device_id() != local_device)
    {
        return None;
    }
    let tlv_count = u16::from_be_bytes(header.get(44..46)?.try_into().ok()?);
    validate_tlvs(bytes.get(INFO_HEADER_LEN..)?, tlv_count)?;
    Some(PagpClaim {
        source,
        flags,
        local,
        partner,
        partner_count,
    })
}

fn decode_participant(input: &[u8]) -> Option<PagpParticipant> {
    PagpParticipant::new(
        MacAddress::new(input.get(..6)?.try_into().ok()?).ok()?,
        PagpLearnCapability::from_wire(*input.get(6)?)?,
        *input.get(7)?,
        u32::from_be_bytes(input.get(8..12)?.try_into().ok()?),
        u32::from_be_bytes(input.get(12..16)?.try_into().ok()?),
        u32::from_be_bytes(input.get(16..20)?.try_into().ok()?),
    )
    .ok()
}

fn validate_tlvs(mut input: &[u8], count: u16) -> Option<()> {
    if count > MAX_TLVS {
        return None;
    }
    for _ in 0..count {
        let kind = u16::from_be_bytes(input.get(..2)?.try_into().ok()?);
        let length = usize::from(u16::from_be_bytes(input.get(2..4)?.try_into().ok()?));
        if !(4..=68).contains(&length) || !matches!(kind, 1..=4) {
            return None;
        }
        let value = input.get(4..length)?;
        // Retain no arbitrary extension bytes: validate only the four TLV forms
        // described by the maintained Wireshark PAgP dissector
        match kind {
            1 | 2 if value.len() <= 64 && value.iter().all(|byte| (0x20..=0x7e).contains(byte)) => {
            }
            3 if value.len() == 6 => {}
            4 => {}
            _ => return None,
        }
        input = input.get(length..)?;
    }
    input.is_empty().then_some(())
}
