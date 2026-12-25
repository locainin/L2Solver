//! RFC 7348 VXLAN frame encoding, decoding, and schedule/scope validation

use std::time::Duration;

use l2_canary::CanaryIdentity;
use l2_core::{FrameField, MacAddress};
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, UdpPacket};

use crate::{
    Limits,
    wire::{ETHERNET_HEADER_LEN, IPV4_ETHER_TYPE, encode_ipv4_udp_array, write_ethernet_header},
};

use super::types::{
    VXLAN_FRAME_LEN, VXLAN_HEADER_LEN, VXLAN_MAX_VNI, VXLAN_MIN_INTERVAL, VXLAN_PAYLOAD_LEN,
    VXLAN_SOURCE_PORT_BASE, VXLAN_SOURCE_PORT_MASK, VXLAN_UDP_PORT, VXLAN_VALID_FLAGS,
    VxlanCanaryStep, VxlanEndpoint, VxlanProbeError,
};

#[derive(Clone, Copy)]
pub(super) struct DecodedEnvelope<'a> {
    pub(super) outer_source: VxlanEndpoint,
    pub(super) outer_destination: VxlanEndpoint,
    pub(super) vni: u32,
    pub(super) inner_source: MacAddress,
    pub(super) inner_destination: MacAddress,
    pub(super) payload: &'a [u8],
}

pub(super) fn decode_envelope(bytes: &[u8]) -> Option<DecodedEnvelope<'_>> {
    let outer = l2_core::decode(bytes).ok()?;
    if !outer.vlan_tags.is_empty() || outer.field != FrameField::EtherType(IPV4_ETHER_TYPE) {
        return None;
    }
    let ip = Ipv4Packet::new_checked(outer.payload).ok()?;
    let reserved_flag = outer.payload.get(6).is_none_or(|byte| byte & 0x80 != 0);
    if ip.version() != 4
        || reserved_flag
        || !ip.verify_checksum()
        || ip.next_header() != IpProtocol::Udp
        || ip.more_frags()
        || ip.frag_offset() != 0
    {
        return None;
    }
    let udp = UdpPacket::new_checked(ip.payload()).ok()?;
    // IPv4 permits an omitted UDP checksum, but authenticated evidence requires one
    if udp.dst_port() != VXLAN_UDP_PORT
        || usize::from(udp.len()) != ip.payload().len()
        || udp.checksum() == 0
        || !udp.verify_checksum(
            &IpAddress::Ipv4(ip.src_addr()),
            &IpAddress::Ipv4(ip.dst_addr()),
        )
    {
        return None;
    }
    let payload = udp.payload();
    let &[
        flags,
        reserved_a,
        reserved_b,
        reserved_c,
        vni_a,
        vni_b,
        vni_c,
        reserved_d,
    ] = payload.get(..VXLAN_HEADER_LEN)?
    else {
        return None;
    };
    if flags != VXLAN_VALID_FLAGS || [reserved_a, reserved_b, reserved_c, reserved_d] != [0; 4] {
        return None;
    }
    let vni = u32::from_be_bytes([0, vni_a, vni_b, vni_c]);
    if vni == 0 {
        return None;
    }
    let inner = l2_core::decode(payload.get(VXLAN_HEADER_LEN..)?).ok()?;
    if !inner.vlan_tags.is_empty()
        || inner.field != FrameField::EtherType(l2_canary::ETHER_TYPE)
        || inner.source == inner.destination
    {
        return None;
    }
    Some(DecodedEnvelope {
        outer_source: VxlanEndpoint::new(MacAddress::new(outer.source).ok()?, ip.src_addr())
            .ok()?,
        outer_destination: VxlanEndpoint::new(
            MacAddress::new(outer.destination).ok()?,
            ip.dst_addr(),
        )
        .ok()?,
        vni,
        inner_source: MacAddress::new(inner.source).ok()?,
        inner_destination: MacAddress::new(inner.destination).ok()?,
        payload: inner.payload,
    })
}

pub(super) fn validate_scope(
    steps: &[VxlanCanaryStep],
    destination: VxlanEndpoint,
    vni: u32,
    inner_source: MacAddress,
    inner_destination: MacAddress,
) -> Result<(), VxlanProbeError> {
    if !(1..=VXLAN_MAX_VNI).contains(&vni) {
        return Err(VxlanProbeError::InvalidVni);
    }
    if inner_source == inner_destination {
        return Err(VxlanProbeError::InvalidInnerIdentity);
    }
    for (index, step) in steps.iter().enumerate() {
        let source = step.source();
        if source.mac() == destination.mac() || source.ip() == destination.ip() {
            return Err(VxlanProbeError::EndpointLoop);
        }
        if steps.get(..index).is_some_and(|prior| {
            // MAC mobility requires distinct VTEPs rather than aliases of one endpoint
            prior.iter().any(|item| {
                let prev = item.source();
                prev.mac() == source.mac() || prev.ip() == source.ip()
            })
        }) {
            return Err(VxlanProbeError::DuplicateVtep);
        }
    }
    Ok(())
}

pub(super) fn validate_sequences(
    steps: &[VxlanCanaryStep],
) -> Result<CanaryIdentity, VxlanProbeError> {
    let first = steps.first().ok_or(VxlanProbeError::InvalidStepCount)?;
    let identity = first.canary().identity();
    let mut previous = first.canary().sequence();
    for step in steps.iter().skip(1) {
        let canary = step.canary();
        if canary.identity() != identity || previous.checked_add(1) != Some(canary.sequence()) {
            return Err(VxlanProbeError::InvalidSequence);
        }
        previous = canary.sequence();
    }
    Ok(identity)
}

pub(super) fn validate_schedule(
    count: usize,
    interval: Duration,
    limits: Limits,
) -> Result<(), VxlanProbeError> {
    if interval < VXLAN_MIN_INTERVAL {
        return Err(VxlanProbeError::InvalidInterval);
    }
    let count = u8::try_from(count).map_err(|_| VxlanProbeError::ScheduleExceedsTimeout)?;
    if !crate::wire::fits_burst_timeout(count, interval, limits.timeout()) {
        return Err(VxlanProbeError::ScheduleExceedsTimeout);
    }
    Ok(())
}

pub(super) fn encode_frame(
    source: VxlanEndpoint,
    destination: VxlanEndpoint,
    vni: u32,
    inner_source: MacAddress,
    inner_destination: MacAddress,
    canary_payload: &[u8; l2_canary::WIRE_LEN],
) -> Result<[u8; VXLAN_FRAME_LEN], VxlanProbeError> {
    let [_, vni_a, vni_b, vni_c] = vni.to_be_bytes();
    let mut vxlan = [0_u8; VXLAN_PAYLOAD_LEN];
    vxlan[..VXLAN_HEADER_LEN].copy_from_slice(&[
        VXLAN_VALID_FLAGS,
        0,
        0,
        0,
        vni_a,
        vni_b,
        vni_c,
        0,
    ]);
    write_ethernet_header(
        vxlan
            .get_mut(VXLAN_HEADER_LEN..)
            .ok_or(VxlanProbeError::Length)?,
        inner_destination.bytes(),
        inner_source.bytes(),
        l2_canary::ETHER_TYPE,
    )
    .ok_or(VxlanProbeError::Length)?;
    vxlan
        .get_mut(VXLAN_HEADER_LEN + ETHERNET_HEADER_LEN..)
        .ok_or(VxlanProbeError::Length)?
        .copy_from_slice(canary_payload);
    // Keep deterministic flow entropy inside the RFC-recommended dynamic port range
    let entropy =
        u16::try_from(vni & VXLAN_SOURCE_PORT_MASK).map_err(|_| VxlanProbeError::Length)?;
    encode_ipv4_udp_array::<VXLAN_FRAME_LEN>(
        destination.mac().bytes(),
        source.mac().bytes(),
        source.ip(),
        destination.ip(),
        64,
        VXLAN_SOURCE_PORT_BASE.saturating_add(entropy),
        VXLAN_UDP_PORT,
        &vxlan,
    )
    .ok_or(VxlanProbeError::Length)
}
