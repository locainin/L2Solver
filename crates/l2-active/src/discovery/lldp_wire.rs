//! Shared single-buffer LLDP Ethernet frame encoding for active LLDP-MED and DCBX assessments

use l2_codecs::Tlv;
use l2_core::MacAddress;

use crate::wire::{ETHERNET_HEADER_LEN, write_ethernet_header};

pub(super) const LLDP_DESTINATION: [u8; 6] = [1, 0x80, 0xc2, 0, 0, 14];
pub(super) const LLDP_ETHERTYPE: u16 = 0x88cc;
const SYSTEM_CAPABILITY_BRIDGE: u16 = 0x0004;
const MAX_TLV_VALUE_LEN: usize = 511;

pub(super) enum LldpWireError {
    Lldp(l2_codecs::EncodeError),
    Ethernet(l2_core::EncodeError),
}

/// Encode a canonical untagged LLDP frame directly into one buffer
pub(super) fn encode_lldp_frame(
    source_mac: MacAddress,
    port_id: &[u8],
    ttl_seconds: u16,
    extra_tlvs: &[Tlv<'_>],
) -> Result<Vec<u8>, LldpWireError> {
    let port_tlv_len = port_id
        .len()
        .checked_add(1)
        .ok_or(LldpWireError::Lldp(l2_codecs::EncodeError::LengthOverflow))?;
    if port_tlv_len > MAX_TLV_VALUE_LEN {
        return Err(LldpWireError::Lldp(
            l2_codecs::EncodeError::TlvValueTooLong {
                kind: 2,
                length: port_tlv_len,
                max: MAX_TLV_VALUE_LEN,
            },
        ));
    }
    // Mandatory TLVs: Chassis (2+7) + Port (2+1+port_id) + TTL (2+2) + Capabilities (2+4) + End (2)
    let mut payload_len = (2 + 7) + (2 + port_tlv_len) + (2 + 2) + (2 + 4) + 2;
    for tlv in extra_tlvs {
        if tlv.kind > 127 {
            return Err(LldpWireError::Lldp(
                l2_codecs::EncodeError::InvalidTlvKind { kind: tlv.kind },
            ));
        }
        if tlv.value.len() > MAX_TLV_VALUE_LEN {
            return Err(LldpWireError::Lldp(
                l2_codecs::EncodeError::TlvValueTooLong {
                    kind: tlv.kind,
                    length: tlv.value.len(),
                    max: MAX_TLV_VALUE_LEN,
                },
            ));
        }
        payload_len = payload_len
            .checked_add(2 + tlv.value.len())
            .ok_or(LldpWireError::Lldp(l2_codecs::EncodeError::LengthOverflow))?;
    }
    let total = ETHERNET_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(LldpWireError::Ethernet(
            l2_core::EncodeError::LengthOverflow,
        ))?;
    let mut frame = Vec::with_capacity(total);
    frame.resize(ETHERNET_HEADER_LEN, 0);
    write_ethernet_header(
        &mut frame,
        LLDP_DESTINATION,
        source_mac.bytes(),
        LLDP_ETHERTYPE,
    )
    .ok_or(LldpWireError::Ethernet(
        l2_core::EncodeError::LengthOverflow,
    ))?;
    let [m0, m1, m2, m3, m4, m5] = source_mac.bytes();
    push_tlv(&mut frame, 1, &[4, m0, m1, m2, m3, m4, m5]);
    // Port ID TLV (kind 2, subtype 5 = interface name) written directly without an intermediate Vec
    push_tlv_header(&mut frame, 2, port_tlv_len);
    frame.push(5);
    frame.extend_from_slice(port_id);
    push_tlv(&mut frame, 3, &ttl_seconds.to_be_bytes());
    let [cap_hi, cap_lo] = SYSTEM_CAPABILITY_BRIDGE.to_be_bytes();
    push_tlv(&mut frame, 7, &[cap_hi, cap_lo, cap_hi, cap_lo]);
    for tlv in extra_tlvs {
        push_tlv(&mut frame, tlv.kind, tlv.value);
    }
    // End of LLDPDU TLV (type 0, length 0)
    frame.extend_from_slice(&[0, 0]);
    Ok(frame)
}

fn push_tlv_header(output: &mut Vec<u8>, kind: u8, len: usize) {
    let [.., high, low] = len.to_be_bytes();
    output.push((kind << 1) | high);
    output.push(low);
}

fn push_tlv(output: &mut Vec<u8>, kind: u8, value: &[u8]) {
    push_tlv_header(output, kind, value.len());
    output.extend_from_slice(value);
}
