//! Shared LLDP Ethernet frame encoding for active LLDP-MED and DCBX assessments

use l2_codecs::{LldpFrame, Tlv, Validity};
use l2_core::{EthernetFrame, FrameField};
use l2_onpath::MacAddress;

pub(super) const LLDP_DESTINATION: [u8; 6] = [1, 0x80, 0xc2, 0, 0, 14];
pub(super) const LLDP_ETHERTYPE: u16 = 0x88cc;
const SYSTEM_CAPABILITY_BRIDGE: u16 = 0x0004;

pub(super) enum LldpWireError {
    Lldp(l2_codecs::EncodeError),
    Ethernet(l2_core::EncodeError),
}

/// Encode a canonical untagged LLDP frame with mandatory Chassis/Port/TTL/Capabilities TLVs
/// followed by caller-supplied organization-specific TLVs
pub(super) fn encode_lldp_frame(
    source_mac: MacAddress,
    port_id: &[u8],
    ttl_seconds: u16,
    extra_tlvs: &[Tlv<'_>],
) -> Result<Vec<u8>, LldpWireError> {
    let mut chassis = [0_u8; 7];
    chassis[0] = 4;
    chassis[1..].copy_from_slice(&source_mac.bytes());
    let mut port = Vec::with_capacity(port_id.len() + 1);
    port.push(5);
    port.extend_from_slice(port_id);
    let ttl = ttl_seconds.to_be_bytes();
    let capability = SYSTEM_CAPABILITY_BRIDGE.to_be_bytes();
    let capabilities = [capability[0], capability[1], capability[0], capability[1]];
    let mut tlvs = Vec::with_capacity(4 + extra_tlvs.len());
    tlvs.extend_from_slice(&[
        Tlv {
            kind: 1,
            value: &chassis,
            offset: 0,
        },
        Tlv {
            kind: 2,
            value: &port,
            offset: 0,
        },
        Tlv {
            kind: 3,
            value: &ttl,
            offset: 0,
        },
        Tlv {
            kind: 7,
            value: &capabilities,
            offset: 0,
        },
    ]);
    tlvs.extend_from_slice(extra_tlvs);
    let model = LldpFrame {
        tlvs,
        padding: &[],
        validity: Validity::Valid,
    };
    let mut payload = vec![0_u8; l2_codecs::lldp_encoded_len(&model).map_err(LldpWireError::Lldp)?];
    l2_codecs::encode_lldp(&model, &mut payload).map_err(LldpWireError::Lldp)?;
    let ethernet = EthernetFrame {
        destination: LLDP_DESTINATION,
        source: source_mac.bytes(),
        vlan_tags: Vec::new(),
        field: FrameField::EtherType(LLDP_ETHERTYPE),
        payload: &payload,
        padding: &[],
    };
    let mut frame = vec![0_u8; l2_core::encoded_len(&ethernet).map_err(LldpWireError::Ethernet)?];
    l2_core::encode(&ethernet, &mut frame).map_err(LldpWireError::Ethernet)?;
    Ok(frame)
}
