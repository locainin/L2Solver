//! MSTP and PVST+ BPDU encoders and strict peer-frame classifiers

use l2_core::MacAddress;

use super::mstp::ExtendedStpError;

pub(super) const STP_DESTINATION: [u8; 6] = [0x01, 0x80, 0xc2, 0, 0, 0];
pub(super) const PVST_DESTINATION: [u8; 6] = [0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcd];
pub(super) const STP_LLC: [u8; 3] = [0x42, 0x42, 0x03];
pub(super) const PVST_SNAP: [u8; 8] = [0xaa, 0xaa, 0x03, 0, 0, 0x0c, 0x01, 0x0b];
const MSTP_BPDU_LEN: usize = 102;
const MSTP_PAYLOAD_LEN: usize = STP_LLC.len() + MSTP_BPDU_LEN;
const PVST_BPDU_LEN: usize = 35;
const PVST_ORIGIN_TLV_LEN: usize = 6;
const PVST_PAYLOAD_LEN: usize = PVST_SNAP.len() + PVST_BPDU_LEN + PVST_ORIGIN_TLV_LEN;

#[expect(
    clippy::too_many_arguments,
    reason = "the encoder receives the already validated complete CIST profile"
)]
pub(super) fn encode_mstp(
    source: MacAddress,
    external_root: MacAddress,
    regional_root: MacAddress,
    region_name: &[u8; 32],
    revision: u16,
    digest: [u8; 16],
    external_cost: u32,
    internal_cost: u32,
    port_number: u16,
    remaining_hops: u8,
) -> Result<Vec<u8>, ExtendedStpError> {
    let mut payload = [0_u8; MSTP_PAYLOAD_LEN];
    put(&mut payload, 0, &STP_LLC)?;
    let bpdu = payload
        .get_mut(STP_LLC.len()..)
        .ok_or(ExtendedStpError::InvalidControlField)?;
    put(bpdu, 0, &[0, 0, 3, 2, 0])?;
    bridge_id(bpdu, 5, 0x8000, external_root)?;
    put(bpdu, 13, &external_cost.to_be_bytes())?;
    bridge_id(bpdu, 17, 0x8000, regional_root)?;
    put(bpdu, 25, &(0x8000 | port_number).to_be_bytes())?;
    put(bpdu, 27, &[0, 0, 0x14, 0, 0x02, 0, 0x0f, 0])?;
    put(bpdu, 35, &[0])?;
    put(bpdu, 36, &64_u16.to_be_bytes())?;
    put(bpdu, 38, &[0])?;
    put(bpdu, 39, region_name)?;
    put(bpdu, 71, &revision.to_be_bytes())?;
    put(bpdu, 73, &digest)?;
    put(bpdu, 89, &internal_cost.to_be_bytes())?;
    bridge_id(bpdu, 93, 0x8000, source)?;
    put(bpdu, 101, &[remaining_hops])?;
    encode_length_frame(STP_DESTINATION, source, &payload)
}

pub(super) fn encode_pvst(
    source: MacAddress,
    root: MacAddress,
    vlan: u16,
) -> Result<Vec<u8>, ExtendedStpError> {
    let mut payload = [0_u8; PVST_PAYLOAD_LEN];
    put(&mut payload, 0, &PVST_SNAP)?;
    let bpdu = payload
        .get_mut(PVST_SNAP.len()..PVST_SNAP.len() + PVST_BPDU_LEN)
        .ok_or(ExtendedStpError::InvalidVlanMatrix)?;
    put(bpdu, 0, &[0, 0, 0, 0, 0])?;
    bridge_id(bpdu, 5, vlan, root)?;
    put(bpdu, 13, &0_u32.to_be_bytes())?;
    bridge_id(bpdu, 17, vlan, source)?;
    put(bpdu, 25, &0x8001_u16.to_be_bytes())?;
    put(bpdu, 27, &[0, 0, 0x14, 0, 0x02, 0, 0x0f, 0])?;
    let [vlan_high, vlan_low] = vlan.to_be_bytes();
    put(
        &mut payload,
        PVST_SNAP.len() + PVST_BPDU_LEN,
        &[0, 0, 0, 2, vlan_high, vlan_low],
    )?;
    encode_length_frame(PVST_DESTINATION, source, &payload)
}

fn bridge_id(
    bpdu: &mut [u8],
    offset: usize,
    priority_extension: u16,
    mac: MacAddress,
) -> Result<(), ExtendedStpError> {
    let field = bpdu
        .get_mut(offset..offset + 8)
        .ok_or(ExtendedStpError::InvalidControlField)?;
    put(field, 0, &priority_extension.to_be_bytes())?;
    put(field, 2, &mac.bytes())?;
    Ok(())
}

fn put(output: &mut [u8], offset: usize, value: &[u8]) -> Result<(), ExtendedStpError> {
    let end = offset
        .checked_add(value.len())
        .ok_or(ExtendedStpError::InvalidControlField)?;
    output
        .get_mut(offset..end)
        .ok_or(ExtendedStpError::InvalidControlField)?
        .copy_from_slice(value);
    Ok(())
}

fn encode_length_frame(
    destination: [u8; 6],
    source: MacAddress,
    payload: &[u8],
) -> Result<Vec<u8>, ExtendedStpError> {
    crate::wire::encode_8023_vec(destination, source.bytes(), payload)
        .ok_or(ExtendedStpError::InvalidControlField)
}

pub(super) fn strict_mstp_region(bpdu: &[u8]) -> Option<([u8; 32], u16, [u8; 16])> {
    let header = bpdu.get(..MSTP_BPDU_LEN)?;
    let [0, 0, 3, 2, _] = *header.first_chunk::<5>()? else {
        return None;
    };
    let version_len = usize::from(u16::from_be_bytes(header.get(36..38)?.try_into().ok()?));
    if header.get(35).copied() != Some(0)
        || header.get(38).copied() != Some(0)
        || version_len < 64
        || (version_len - 64) % 16 != 0
        || 38 + version_len > bpdu.len()
    {
        return None;
    }
    let name = header.get(39..71)?.try_into().ok()?;
    let revision = u16::from_be_bytes(header.get(71..73)?.try_into().ok()?);
    let digest = header.get(73..89)?.try_into().ok()?;
    Some((name, revision, digest))
}

pub(super) fn strict_pvst_vlan(bpdu: &[u8]) -> Option<u16> {
    let (tree, trailer) = bpdu.split_at_checked(PVST_BPDU_LEN)?;
    let decoded = l2_codecs::decode_stp(tree).ok()?;
    if decoded.version_id != 0 || decoded.type_id != 0 {
        return None;
    }
    let [0, 0, 0, 2, high, low, ..] = trailer else {
        return None;
    };
    let vlan = u16::from_be_bytes([*high, *low]);
    let root_extension = decoded.root?.wire_priority_and_extension() & 0x0fff;
    let bridge_extension = decoded.bridge?.wire_priority_and_extension() & 0x0fff;
    (crate::wire::valid_vlan(vlan) && root_extension == vlan && bridge_extension == vlan)
        .then_some(vlan)
}
