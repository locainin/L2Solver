//! Strict EAPOL-Key descriptor decoding and canonical Ethernet framing

use l2_codecs::dot1x::{EAPOL_ETHERTYPE, EAPOL_HEADER_LEN, EAPOL_PACKET_KEY, decode_eapol};
use l2_core::{EthernetFrame, FrameField, MacAddress};

use super::types::{
    EapolKeyError, EapolKeyPosture, EapolKeyRelayDirection, KEY_DESCRIPTOR_FIXED_LEN, MIC_LEN,
    MIC_OFFSET,
};

fn decode_posture(body: &[u8]) -> Result<EapolKeyPosture, EapolKeyError> {
    let fixed = body
        .get(..KEY_DESCRIPTOR_FIXED_LEN)
        .ok_or(EapolKeyError::TruncatedDescriptor {
            available: body.len(),
        })?;
    let [
        descriptor_type,
        info_high,
        info_low,
        length_high,
        length_low,
        rest @ ..,
    ] = fixed
    else {
        return Err(EapolKeyError::TruncatedDescriptor {
            available: fixed.len(),
        });
    };
    let descriptor_type = *descriptor_type;
    let key_info = u16::from_be_bytes([*info_high, *info_low]);
    let descriptor_version =
        u8::try_from(key_info & 0x0007).map_err(|_| EapolKeyError::UnsupportedDescriptor {
            descriptor_type,
            version: 0,
        })?;
    if !matches!(descriptor_type, 1 | 2 | 254) || !(1..=3).contains(&descriptor_version) {
        return Err(EapolKeyError::UnsupportedDescriptor {
            descriptor_type,
            version: descriptor_version,
        });
    }
    let key_length = u16::from_be_bytes([*length_high, *length_low]);
    let replay_counter = u64::from_be_bytes(*rest.first_chunk::<8>().ok_or(
        EapolKeyError::TruncatedDescriptor {
            available: body.len(),
        },
    )?);
    let nonce = rest
        .get(8..40)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(EapolKeyError::TruncatedDescriptor {
            available: body.len(),
        })?;
    let &[data_high, data_low] = rest.get(88..90).ok_or(EapolKeyError::TruncatedDescriptor {
        available: body.len(),
    })?
    else {
        return Err(EapolKeyError::TruncatedDescriptor {
            available: body.len(),
        });
    };
    let key_data_length = u16::from_be_bytes([data_high, data_low]);
    let available = body.len() - KEY_DESCRIPTOR_FIXED_LEN;
    if usize::from(key_data_length) != available {
        return Err(EapolKeyError::KeyDataLengthMismatch {
            declared: usize::from(key_data_length),
            available,
        });
    }
    Ok(EapolKeyPosture {
        descriptor_type,
        descriptor_version,
        key_length,
        replay_counter,
        nonce,
        key_data_length,
        key_info,
        mic_field_nonzero: rest
            .get(MIC_OFFSET - 5..MIC_OFFSET - 5 + MIC_LEN)
            .unwrap_or_default()
            .iter()
            .any(|byte| *byte != 0),
    })
}

pub(super) struct BorrowedKeyFrame<'a> {
    pub(super) source: MacAddress,
    pub(super) destination: [u8; 6],
    pub(super) direction: EapolKeyRelayDirection,
    pub(super) posture: EapolKeyPosture,
    pub(super) eapol: &'a [u8],
}

pub(super) fn decode_eapol_key_bytes(
    payload: &[u8],
) -> Result<(EapolKeyPosture, EapolKeyRelayDirection, &[u8]), EapolKeyError> {
    let packet = decode_eapol(payload).map_err(|_| EapolKeyError::InvalidEapol)?;
    if packet.header.packet_type != EAPOL_PACKET_KEY {
        return Err(EapolKeyError::UnsupportedPacketType(
            packet.header.packet_type,
        ));
    }
    let posture = decode_posture(packet.body)?;
    let eapol_len = EAPOL_HEADER_LEN + packet.body.len();
    let eapol = payload
        .get(..eapol_len)
        .ok_or(EapolKeyError::InvalidEapol)?;
    let direction = if posture.acknowledgement() {
        EapolKeyRelayDirection::AuthenticatorToSupplicant
    } else {
        EapolKeyRelayDirection::SupplicantToAuthenticator
    };
    Ok((posture, direction, eapol))
}

pub(super) fn decode_borrowed(captured: &[u8]) -> Result<BorrowedKeyFrame<'_>, EapolKeyError> {
    let ethernet = l2_core::decode(captured).map_err(|_| EapolKeyError::InvalidEthernet)?;
    if ethernet.field != FrameField::EtherType(EAPOL_ETHERTYPE) || !ethernet.vlan_tags.is_empty() {
        return Err(EapolKeyError::InvalidEthernet);
    }
    let source = MacAddress::new(ethernet.source).map_err(|_| EapolKeyError::InvalidEthernet)?;
    let (posture, direction, eapol) = decode_eapol_key_bytes(ethernet.payload)?;
    Ok(BorrowedKeyFrame {
        source,
        destination: ethernet.destination,
        direction,
        posture,
        eapol,
    })
}

pub(super) fn encode_peer_frame(
    source: MacAddress,
    destination: MacAddress,
    eapol: &[u8],
) -> Result<Vec<u8>, EapolKeyError> {
    let ethernet = EthernetFrame {
        destination: destination.bytes(),
        source: source.bytes(),
        vlan_tags: l2_core::VlanTags::new(),
        field: FrameField::EtherType(EAPOL_ETHERTYPE),
        payload: eapol,
        padding: &[],
    };
    let mut frame = vec![0_u8; l2_core::encoded_len(&ethernet).map_err(|_| EapolKeyError::Encode)?];
    l2_core::encode(&ethernet, &mut frame).map_err(|_| EapolKeyError::Encode)?;
    Ok(frame)
}
