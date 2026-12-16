//! Structural MKA EAPOL frame filtering and parameter-set decoding

use l2_codecs::dot1x::{EAPOL_ETHERTYPE, EAPOL_PACKET_MKA, decode_eapol};
use l2_core::FrameField;
use l2_onpath::MacAddress;

use super::{MkaMacsecCapability, MkaPosture};

const PAE_GROUP: [u8; 6] = [0x01, 0x80, 0xc2, 0, 0, 0x03];
const BASIC_PARAMETER_LEN: usize = 32;
const DEFAULT_ICV_LEN: usize = 16;
const MAX_PARAMETER_SETS: usize = 64;

pub(super) enum MkaClassification {
    Posture(MacAddress, MkaPosture),
    Malformed,
    Unrelated,
}

pub(super) fn decode_frame(bytes: &[u8], local: MacAddress) -> MkaClassification {
    let Ok(ethernet) = l2_core::decode(bytes) else {
        return MkaClassification::Unrelated;
    };
    if ethernet.field != FrameField::EtherType(EAPOL_ETHERTYPE)
        || !ethernet.vlan_tags.is_empty()
        || (ethernet.destination != PAE_GROUP && ethernet.destination != local.bytes())
        || ethernet.source == local.bytes()
    {
        return MkaClassification::Unrelated;
    }
    let Ok(source) = MacAddress::new(ethernet.source) else {
        return MkaClassification::Malformed;
    };
    let Ok(eapol) = decode_eapol(ethernet.payload) else {
        return MkaClassification::Malformed;
    };
    if eapol.header.packet_type != EAPOL_PACKET_MKA {
        return MkaClassification::Unrelated;
    }
    parse_posture(eapol.body).map_or(MkaClassification::Malformed, |posture| {
        MkaClassification::Posture(source, posture)
    })
}

fn parse_posture(body: &[u8]) -> Option<MkaPosture> {
    if body.len() < BASIC_PARAMETER_LEN + DEFAULT_ICV_LEN || !body.len().is_multiple_of(4) {
        return None;
    }
    let version = *body.first()?;
    if !(1..=3).contains(&version) {
        return None;
    }
    let flags_length = *body.get(2)?;
    let basic_body_len = usize::from(flags_length & 0x0f) * 256 + usize::from(*body.get(3)?);
    if basic_body_len < 28 {
        return None;
    }
    let basic_end = 4_usize.checked_add(align_word(basic_body_len)?)?;
    let parameter_end = body.len().checked_sub(DEFAULT_ICV_LEN)?;
    if basic_end > parameter_end {
        return None;
    }
    let sci = body.get(4..12)?.try_into().ok()?;
    let capability = match (flags_length >> 4) & 3 {
        0 => MkaMacsecCapability::NotImplemented,
        1 => MkaMacsecCapability::Integrity,
        2 => MkaMacsecCapability::Confidentiality,
        _ => MkaMacsecCapability::ConfidentialityWithOffsets,
    };
    let mut cursor = basic_end;
    let mut count = 0_usize;
    let mut parameter_flags = 0_u8;
    let mut cipher_suite = None;
    while cursor < parameter_end {
        count += 1;
        if count > MAX_PARAMETER_SETS {
            return None;
        }
        let kind = *body.get(cursor)?;
        let high = *body.get(cursor + 2)?;
        let low = *body.get(cursor + 3)?;
        let length = usize::from(high & 0x0f) * 256 + usize::from(low);
        let value_start = cursor.checked_add(4)?;
        let next = value_start.checked_add(align_word(length)?)?;
        if next > parameter_end {
            return None;
        }
        match kind & 0x7f {
            3 if length >= 8 => parameter_flags |= 1,
            4 if length == 0 || length == 28 || length >= 36 => {
                parameter_flags |= 2;
                // A 28-byte Distributed SAK uses implicit GCM-AES-128 (4-byte KN + 24-byte wrapped key);
                // only extended layouts (>= 36 bytes) carry an explicit 8-byte cipher suite after the KN
                if length >= 36 {
                    cipher_suite = body.get(value_start + 4..value_start + 12)?.try_into().ok();
                }
            }
            _ => {}
        }
        cursor = next;
    }
    Some(MkaPosture {
        version,
        key_server_priority: *body.get(1)?,
        basic_flags: flags_length & 0xf0,
        capability,
        sci,
        parameter_flags,
        cipher_suite,
    })
}

const fn align_word(length: usize) -> Option<usize> {
    match length.checked_add(3) {
        Some(padded) => Some(padded & !3),
        None => None,
    }
}
