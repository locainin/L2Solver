//! Decode the version 1 DTP TLV profile with finite work

use l2_codecs::switching::{DtpError, decode_dtp};
use l2_core::{EthernetFrame, FrameField};
use l2_onpath::MacAddress;

use super::{DtpAdvertisement, DtpEvidence, DtpMalformed, DtpStatus, DtpTrunkType};
use crate::{
    cisco_snap::{self as wire, CISCO_MULTICAST, Candidate, push_tlv_u16},
    wire::zero_pad,
};

const SNAP: [u8; 8] = [0xaa, 0xaa, 3, 0, 0, 0x0c, 0x20, 0x04];
const MIN_PAYLOAD_LEN: usize = 46;

pub(super) fn encode_profile(
    source: MacAddress,
    domain: &[u8],
    status: u8,
    trunk_type: u8,
    sender_id: MacAddress,
) -> Result<Vec<u8>, l2_core::EncodeError> {
    let mut payload = Vec::with_capacity(SNAP.len() + 26 + domain.len());
    payload.extend_from_slice(&SNAP);
    payload.push(1);
    let _ = push_tlv_u16(&mut payload, 1, domain);
    let _ = push_tlv_u16(&mut payload, 2, &[status]);
    let _ = push_tlv_u16(&mut payload, 3, &[trunk_type]);
    let _ = push_tlv_u16(&mut payload, 4, &sender_id.bytes());
    let pad_len = MIN_PAYLOAD_LEN.saturating_sub(payload.len());
    let ethernet = EthernetFrame {
        destination: CISCO_MULTICAST,
        source: source.bytes(),
        vlan_tags: Vec::new(),
        field: FrameField::Length(u16::try_from(payload.len()).unwrap_or(u16::MAX)),
        payload: &payload,
        padding: zero_pad(pad_len).unwrap_or(&[]),
    };
    let mut frame = vec![0_u8; l2_core::encoded_len(&ethernet)?];
    l2_core::encode(&ethernet, &mut frame)?;
    Ok(frame)
}

pub(super) fn classify(frame: &[u8]) -> Option<DtpEvidence> {
    Some(match wire::classify(frame, 0x2004)? {
        Candidate::MalformedEnvelope => DtpEvidence::Malformed(DtpMalformed::Ethernet),
        Candidate::Payload { source, .. } if !wire::valid_source(source) => {
            DtpEvidence::Malformed(DtpMalformed::SourceMac)
        }
        Candidate::Payload { source, bytes } => decode(source, bytes),
    })
}

fn decode(source: [u8; 6], payload: &[u8]) -> DtpEvidence {
    match decode_dtp(payload) {
        Ok(frame) => DtpEvidence::Advertisement(DtpAdvertisement {
            source,
            domain: frame.domain,
            status: frame.status.map(DtpStatus),
            trunk_type: frame.trunk_type.map(DtpTrunkType),
            sender_id: frame.sender_id,
        }),
        Err(DtpError::UnsupportedVersion(version)) => DtpEvidence::UnsupportedVersion(version),
        Err(DtpError::LimitExceeded) => DtpEvidence::LimitExceeded,
        Err(DtpError::Malformed) => DtpEvidence::Malformed(DtpMalformed::Protocol),
    }
}
