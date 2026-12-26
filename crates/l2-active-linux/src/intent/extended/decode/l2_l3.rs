//! Extended OPEN-record dispatch and IPv6, ARP, `QinQ`, VXLAN, ISL, and STP decoders

use std::{
    io,
    num::NonZeroU8,
    time::{Duration, Instant},
};

use l2_active::{
    NeighborOverrideAssessment,
    dhcpv6::{Dhcpv6ClientTransaction, Dhcpv6ServerMessage, Dhcpv6ShieldAssessment},
    dot1q::{ProviderQinQMonitor, ProviderQinQProbe, TaggedArpAssessment},
    isl::IslCanaryProbe,
    router::RaGuardAssessment,
    stp::{MstpProbe, PvstProbe, StpAlternateProbe, StpLoadKind, StpLoadProbe},
    vxlan::{VxlanAuthenticatedStep, VxlanEndpoint, VxlanProbe},
};
use l2_canary::Canary;
use l2_core::MacAddress;

use crate::{
    intent::Intent,
    invalid_input,
    wire::{Reader, read_canary_identity, read_trailer},
};

use super::super::wire_helpers::{read_acknowledgement, read_qinq_stack};
use super::control::{
    decode_access_and_switching, decode_cdp_and_lldp, decode_dcbx, decode_glbp, decode_hsrp,
    decode_lacp_and_pagp, decode_udld, decode_vrrp,
};

/// Independently reconstruct one extended intent and deadline from a typed OPEN record
///
/// # Errors
/// Rejects unknown tags, malformed or out-of-range fields, and missing consent
pub fn decode_open(
    tag: u8,
    reader: &mut Reader<'_>,
    source_mac: MacAddress,
) -> io::Result<(Intent, Instant)> {
    match tag {
        38 | 39 => decode_ipv6_state(tag, source_mac, reader),
        40 | 41 => decode_override_and_arp(tag, source_mac, reader),
        42..=44 => decode_qinq_and_vxlan(tag, source_mac, reader),
        45..=47 => decode_isl_and_stp(tag, source_mac, reader),
        48 | 49 => decode_mstp_and_pvst(tag, source_mac, reader),
        50 | 51 => decode_cdp_and_lldp(tag, source_mac, reader),
        52 => decode_dcbx(tag, source_mac, reader),
        53 => decode_hsrp(tag, source_mac, reader),
        54 => decode_vrrp(tag, source_mac, reader),
        55 | 56 => decode_glbp(tag, source_mac, reader),
        57 | 58 => decode_lacp_and_pagp(tag, source_mac, reader),
        59 => decode_udld(tag, source_mac, reader),
        60..=64 => decode_access_and_switching(tag, source_mac, reader),
        _ => Err(crate::wire::invalid_record()),
    }
}

fn decode_ipv6_state(
    tag: u8,
    source_mac: MacAddress,
    reader: &mut Reader<'_>,
) -> io::Result<(Intent, Instant)> {
    match tag {
        38 => {
            let acknowledgement = read_acknowledgement(reader)?;
            let source_ip = reader.ipv6()?;
            let prefix = reader.ipv6()?;
            let prefix_len = reader.u8()?;
            let router_lifetime = Duration::from_millis(reader.u64()?);
            let valid_lifetime = Duration::from_millis(reader.u64()?);
            let preferred_lifetime = Duration::from_millis(reader.u64()?);
            let (limits, requested) = read_trailer(reader)?;
            let assessment = RaGuardAssessment::new(
                source_mac,
                source_ip,
                prefix,
                prefix_len,
                router_lifetime,
                valid_lifetime,
                preferred_lifetime,
                limits,
            )
            .map_err(invalid_input)?;
            Ok((Intent::ra_guard(&assessment, acknowledgement)?, requested))
        }
        39 => {
            let acknowledgement = read_acknowledgement(reader)?;
            let message = match reader.u8()? {
                2 => Dhcpv6ServerMessage::Advertise,
                7 => Dhcpv6ServerMessage::Reply,
                _ => return Err(crate::wire::invalid_record()),
            };
            let transaction = reader.array::<3>()?;
            let client_duid = crate::buffer::copy(reader.u8_slice()?)?;
            let iaid = reader.u32()?;
            let server_ip = reader.ipv6()?;
            let server_duid = crate::buffer::copy(reader.u8_slice()?)?;
            let client_mac = reader.mac()?;
            let client_ip = reader.ipv6()?;
            let offered_address = reader.ipv6()?;
            let preferred_lifetime = Duration::from_millis(reader.u64()?);
            let valid_lifetime = Duration::from_millis(reader.u64()?);
            let (limits, requested) = read_trailer(reader)?;
            let client = Dhcpv6ClientTransaction::new(transaction, &client_duid, iaid)
                .map_err(invalid_input)?;
            let assessment = Dhcpv6ShieldAssessment::new(
                message,
                client,
                source_mac,
                server_ip,
                &server_duid,
                client_mac,
                client_ip,
                offered_address,
                preferred_lifetime,
                valid_lifetime,
                limits,
            )
            .map_err(invalid_input)?;
            Ok((
                Intent::dhcpv6_shield(&assessment, acknowledgement)?,
                requested,
            ))
        }
        _ => Err(crate::wire::invalid_record()),
    }
}

fn decode_override_and_arp(
    tag: u8,
    source_mac: MacAddress,
    reader: &mut Reader<'_>,
) -> io::Result<(Intent, Instant)> {
    match tag {
        40 => {
            let acknowledgement = read_acknowledgement(reader)?;
            let observer_mac = reader.mac()?;
            let observer_ip = reader.ipv6()?;
            let prefix_len = reader.u8()?;
            let target_ip = reader.ipv6()?;
            let legitimate_owner_mac = reader.mac()?;
            let (limits, requested) = read_trailer(reader)?;
            let assessment = NeighborOverrideAssessment::new(
                observer_mac,
                observer_ip,
                prefix_len,
                target_ip,
                source_mac,
                legitimate_owner_mac,
                limits,
            )
            .map_err(invalid_input)?;
            Ok((
                Intent::neighbor_override(&assessment, acknowledgement)?,
                requested,
            ))
        }
        41 => {
            let acknowledgement = read_acknowledgement(reader)?;
            let legitimate_owner_mac = reader.mac()?;
            let target_mac = reader.mac()?;
            let claimed_ip = reader.ipv4()?;
            let target_ip = reader.ipv4()?;
            let vlan = reader.u16()?;
            let (limits, requested) = read_trailer(reader)?;
            let assessment = TaggedArpAssessment::new(
                source_mac,
                legitimate_owner_mac,
                target_mac,
                claimed_ip,
                target_ip,
                vlan,
                limits,
            )
            .map_err(invalid_input)?;
            Ok((Intent::tagged_arp(&assessment, acknowledgement)?, requested))
        }
        _ => Err(crate::wire::invalid_record()),
    }
}

fn decode_qinq_and_vxlan(
    tag: u8,
    source_mac: MacAddress,
    reader: &mut Reader<'_>,
) -> io::Result<(Intent, Instant)> {
    match tag {
        42 => {
            let acknowledgement = read_acknowledgement(reader)?;
            let destination = reader.array::<6>()?;
            let stack = read_qinq_stack(reader)?;
            let canary_identity = read_canary_identity(reader)?;
            let payload = reader.array::<{ l2_canary::WIRE_LEN }>()?;
            let (limits, requested) = read_trailer(reader)?;
            let probe = ProviderQinQProbe::from_authenticated_payload(
                source_mac,
                destination,
                stack,
                canary_identity,
                payload,
                limits,
            )
            .map_err(invalid_input)?;
            Ok((
                Intent::provider_qinq_probe(&probe, acknowledgement)?,
                requested,
            ))
        }
        43 => {
            let stack = read_qinq_stack(reader)?;
            let canary_identity = read_canary_identity(reader)?;
            let sequence = reader.u64()?;
            let nonce = reader.array::<{ l2_canary::NONCE_LEN }>()?;
            let (limits, requested) = read_trailer(reader)?;
            let canary = Canary::new(canary_identity, sequence, nonce).map_err(invalid_input)?;
            let monitor = ProviderQinQMonitor::new(source_mac, &canary, stack, limits);
            Ok((Intent::provider_qinq_monitor(&monitor), requested))
        }
        44 => {
            let acknowledgement = read_acknowledgement(reader)?;
            let destination =
                VxlanEndpoint::new(reader.mac()?, reader.ipv4()?).map_err(invalid_input)?;
            let vni = reader.u32()?;
            let inner_source = reader.mac()?;
            let inner_destination = reader.mac()?;
            let interval = Duration::from_millis(reader.u64()?);
            let steps = reader.read_vec(|reader| {
                let source =
                    VxlanEndpoint::new(reader.mac()?, reader.ipv4()?).map_err(invalid_input)?;
                let payload = reader.array::<{ l2_canary::WIRE_LEN }>()?;
                VxlanAuthenticatedStep::new(source, payload).map_err(invalid_input)
            })?;
            if !(1..=usize::from(l2_active::vxlan::VXLAN_MAX_MOBILITY_STEPS)).contains(&steps.len())
            {
                return Err(crate::wire::invalid_record());
            }
            if steps
                .first()
                .is_none_or(|first| first.source().mac() != source_mac)
            {
                return Err(crate::wire::invalid_record());
            }
            let (limits, requested) = read_trailer(reader)?;
            let probe = VxlanProbe::from_authenticated_steps(
                &steps,
                destination,
                vni,
                inner_source,
                inner_destination,
                interval,
                limits,
            )
            .map_err(invalid_input)?;
            Ok((Intent::vxlan(&probe, acknowledgement)?, requested))
        }
        _ => Err(crate::wire::invalid_record()),
    }
}

fn decode_isl_and_stp(
    tag: u8,
    source_mac: MacAddress,
    reader: &mut Reader<'_>,
) -> io::Result<(Intent, Instant)> {
    match tag {
        45 => {
            let acknowledgement = read_acknowledgement(reader)?;
            let destination_mac = reader.mac()?;
            let vlan_id = reader.u16()?;
            let priority = reader.u8()?;
            let port_index = reader.non_zero_u16()?;
            let canary_identity = read_canary_identity(reader)?;
            let payload = reader.array::<{ l2_canary::WIRE_LEN }>()?;
            let (limits, requested) = read_trailer(reader)?;
            let probe = IslCanaryProbe::from_authenticated_payload(
                source_mac,
                destination_mac,
                vlan_id,
                priority,
                port_index,
                canary_identity,
                payload,
                limits,
            )
            .map_err(invalid_input)?;
            Ok((Intent::isl_canary(&probe, acknowledgement)?, requested))
        }
        46 => {
            let acknowledgement = read_acknowledgement(reader)?;
            let kind = match reader.u8()? {
                0 => StpLoadKind::Configuration,
                1 => StpLoadKind::TopologyChange,
                _ => return Err(crate::wire::invalid_record()),
            };
            let identity_count = reader.u8()?;
            let (limits, requested) = read_trailer(reader)?;
            let probe = StpLoadProbe::new(source_mac, kind, identity_count, limits)
                .map_err(invalid_input)?;
            Ok((Intent::stp_load(&probe, acknowledgement)?, requested))
        }
        47 => {
            let acknowledgement = read_acknowledgement(reader)?;
            let root_mac = reader.mac()?;
            let root_path_cost = reader.non_zero_u32()?;
            let port_number = reader.non_zero_u16()?;
            let (limits, requested) = read_trailer(reader)?;
            let probe =
                StpAlternateProbe::new(source_mac, root_mac, root_path_cost, port_number, limits)
                    .map_err(invalid_input)?;
            Ok((Intent::stp_alternate(&probe, acknowledgement)?, requested))
        }
        _ => Err(crate::wire::invalid_record()),
    }
}

fn decode_mstp_and_pvst(
    tag: u8,
    source_mac: MacAddress,
    reader: &mut Reader<'_>,
) -> io::Result<(Intent, Instant)> {
    match tag {
        48 => {
            let acknowledgement = read_acknowledgement(reader)?;
            let external_root = reader.mac()?;
            let regional_root = reader.mac()?;
            let region_name = crate::buffer::copy(reader.u8_slice()?)?;
            let revision = reader.u16()?;
            let digest = reader.array::<16>()?;
            let external_root_cost = reader.u32()?;
            let internal_root_cost = reader.u32()?;
            let port_number = reader.non_zero_u16()?;
            let remaining_hops =
                NonZeroU8::new(reader.u8()?).ok_or_else(crate::wire::invalid_record)?;
            let sends = NonZeroU8::new(reader.u8()?).ok_or_else(crate::wire::invalid_record)?;
            let (limits, requested) = read_trailer(reader)?;
            let probe = MstpProbe::new(
                source_mac,
                external_root,
                regional_root,
                &region_name,
                revision,
                digest,
                external_root_cost,
                internal_root_cost,
                port_number,
                remaining_hops,
                sends,
                limits,
            )
            .map_err(invalid_input)?;
            Ok((Intent::mstp(&probe, acknowledgement)?, requested))
        }
        49 => {
            let acknowledgement = read_acknowledgement(reader)?;
            let root_mac = reader.mac()?;
            let vlans = reader.read_vec(Reader::u16)?;
            let (limits, requested) = read_trailer(reader)?;
            let probe =
                PvstProbe::new(source_mac, root_mac, &vlans, limits).map_err(invalid_input)?;
            Ok((Intent::pvst(&probe, acknowledgement)?, requested))
        }
        _ => Err(crate::wire::invalid_record()),
    }
}
