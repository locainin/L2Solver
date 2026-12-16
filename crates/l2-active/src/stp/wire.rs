//! Recognize the supported untagged IEEE STP envelope

use l2_capture::CapturedFrame;
use l2_codecs::StpError;
use l2_core::FrameField;
use l2_onpath::MacAddress;

use super::{MalformedStp, StpEvidence};

const STP_DESTINATION: [u8; 6] = [0x01, 0x80, 0xc2, 0, 0, 0];
const STP_DSAP: u8 = 0x42;
const ETHERNET_HEADER: usize = 14;

pub fn encode_superior_probe(source: MacAddress) -> Result<Vec<u8>, l2_core::EncodeError> {
    encode_superior_probe_with_flags(source, 0)
}

pub fn encode_superior_probe_with_flags(
    source: MacAddress,
    flags: u8,
) -> Result<Vec<u8>, l2_core::EncodeError> {
    // 802.1D LLC plus a classic configuration BPDU claiming priority-zero root and bridge IDs
    let payload = build_bpdu_common([0, 0, flags], 0, source, 0, 0, source, 0x8001);
    encode_stp_frame(source, &payload)
}

pub fn encode_tcn_probe(source: MacAddress) -> Result<Vec<u8>, l2_core::EncodeError> {
    // IEEE 802.1D TCN is only the LLC header and four-byte common BPDU header
    encode_stp_frame(source, &[STP_DSAP, STP_DSAP, 0x03, 0, 0, 0, 0x80])
}

pub fn encode_alternate_probe(
    source: MacAddress,
    root: MacAddress,
    root_path_cost: u32,
    port_number: u16,
) -> Result<Vec<u8>, l2_core::EncodeError> {
    // RSTP role bits 01 advertise an alternate/backup port without learning or forwarding
    let common = build_bpdu_common(
        [2, 2, 0x04],
        0,
        root,
        root_path_cost,
        0x8000,
        source,
        0x8000 | port_number,
    );
    let mut payload = [0_u8; 39];
    payload[..38].copy_from_slice(&common);
    // Baseline RSTP requires an explicit zero version-one extension length
    payload[38] = 0;
    encode_stp_frame(source, &payload)
}

fn build_bpdu_common(
    version_type_flags: [u8; 3],
    root_priority: u16,
    root: MacAddress,
    root_path_cost: u32,
    bridge_priority: u16,
    bridge: MacAddress,
    port_id: u16,
) -> [u8; 38] {
    let mut payload = [0_u8; 38];
    payload[..3].copy_from_slice(&[STP_DSAP, STP_DSAP, 0x03]);
    payload[5..8].copy_from_slice(&version_type_flags);
    payload[8..10].copy_from_slice(&root_priority.to_be_bytes());
    payload[10..16].copy_from_slice(&root.bytes());
    payload[16..20].copy_from_slice(&root_path_cost.to_be_bytes());
    payload[20..22].copy_from_slice(&bridge_priority.to_be_bytes());
    payload[22..28].copy_from_slice(&bridge.bytes());
    payload[28..30].copy_from_slice(&port_id.to_be_bytes());
    payload[30..38].copy_from_slice(&[0, 0, 0x14, 0, 0x02, 0, 0x0f, 0]);
    payload
}

fn encode_stp_frame(source: MacAddress, payload: &[u8]) -> Result<Vec<u8>, l2_core::EncodeError> {
    let pad_len = 46_usize.saturating_sub(payload.len());
    let ethernet = l2_core::EthernetFrame {
        destination: STP_DESTINATION,
        source: source.bytes(),
        vlan_tags: Vec::new(),
        field: FrameField::Length(u16::try_from(payload.len()).unwrap_or(u16::MAX)),
        payload,
        padding: crate::wire::zero_pad(pad_len).unwrap_or(&[]),
    };
    let mut frame = vec![0_u8; l2_core::encoded_len(&ethernet)?];
    l2_core::encode(&ethernet, &mut frame)?;
    Ok(frame)
}

pub fn classify(frame: &CapturedFrame) -> Option<StpEvidence> {
    let bytes = frame.bytes();
    if bytes.get(..STP_DESTINATION.len())? != STP_DESTINATION {
        return None;
    }
    let ethernet = match l2_core::decode(bytes) {
        Ok(ethernet) => ethernet,
        // A broken length still identifies a candidate when STP LLC is visible
        Err(error) if bytes.get(ETHERNET_HEADER) == Some(&STP_DSAP) => {
            return Some(StpEvidence::Malformed(MalformedStp::Ethernet(error)));
        }
        Err(_) => return None,
    };
    if !ethernet.vlan_tags.is_empty()
        || !matches!(ethernet.field, FrameField::Length(_))
        || ethernet.payload.first() != Some(&STP_DSAP)
    {
        return None;
    }
    if MacAddress::new(ethernet.source).is_err() {
        return Some(StpEvidence::Malformed(MalformedStp::SourceAddress));
    }
    // Keep unsupported versions distinct from structurally broken packets
    Some(match l2_codecs::decode_stp(ethernet.payload) {
        Ok(_) => StpEvidence::Decoded,
        Err(
            error @ (StpError::UnsupportedVersion { .. }
            | StpError::UnsupportedType { .. }
            | StpError::UnsupportedExtension { .. }),
        ) => StpEvidence::Unsupported(error),
        Err(error) => StpEvidence::Malformed(MalformedStp::Bpdu(error)),
    })
}

pub fn decoded(frame: &CapturedFrame) -> Option<l2_codecs::StpFrame<'_>> {
    let ethernet = l2_core::decode(frame.bytes()).ok()?;
    l2_codecs::decode_stp(ethernet.payload).ok()
}
