use std::{
    io,
    num::{NonZeroU8, NonZeroU16, NonZeroU32},
    time::{Duration, Instant},
};

use l2_active::{
    NeighborOverrideAssessment,
    dhcpv6::{Dhcpv6ClientTransaction, Dhcpv6ServerMessage, Dhcpv6ShieldAssessment},
    discovery::{
        CdpProfile, CdpRefreshProbe, DcbxApplication, DcbxEts, DcbxPfc, DcbxProbe, DcbxProfile,
        LldpMedApplication, LldpMedProbe, LldpMedProfile,
    },
    dot1q::{ProviderQinQMonitor, ProviderQinQProbe, TaggedArpAssessment},
    dot1x::{EapolKeyMonitor, EapolKeyRelayProbe},
    first_hop::{
        glbp::{GlbpMonitor, GlbpProbe, GlbpProfile},
        hsrp::{HsrpAdvertisementProbe, HsrpAdvertisementProfile},
        vrrp::VrrpV3Probe,
    },
    isl::IslCanaryProbe,
    lacp::LacpProbe,
    mka::MkaPostureProbe,
    pagp::PagpProbe,
    pppoe::PppoeDiscoveryProbe,
    router::RaGuardAssessment,
    stp::{MstpProbe, PvstProbe, StpAlternateProbe, StpLoadKind, StpLoadProbe},
    switching::vtp::{VtpDatabaseRequestProbe, VtpVersion},
    udld::{UdldOpcode, UdldProbe},
    vxlan::{VxlanAuthenticatedStep, VxlanEndpoint, VxlanProbe},
};
use l2_canary::Canary;
use l2_onpath::MacAddress;

use crate::{intent::Intent, wire::Reader};

use super::wire_helpers::{
    invalid_input, read_acknowledgement, read_canary_identity, read_dcbx_algorithms,
    read_dcbx_selector, read_eapol_key_direction, read_glbp_state, read_hsrp_opcode,
    read_hsrp_state, read_lacp_participant, read_optional_bytes, read_optional_ipv4,
    read_pagp_flags, read_pagp_participant, read_qinq_stack, read_trailer, read_udld_flags,
    read_udld_identity,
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
            let count = usize::from(reader.u8()?);
            if !(1..=usize::from(l2_active::vxlan::VXLAN_MAX_MOBILITY_STEPS)).contains(&count) {
                return Err(crate::wire::invalid_record());
            }
            let mut steps = Vec::new();
            steps.try_reserve_exact(count).map_err(io::Error::other)?;
            for _ in 0..count {
                let source =
                    VxlanEndpoint::new(reader.mac()?, reader.ipv4()?).map_err(invalid_input)?;
                let payload = reader.array::<{ l2_canary::WIRE_LEN }>()?;
                steps.push(VxlanAuthenticatedStep::new(source, payload).map_err(invalid_input)?);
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
            let count = usize::from(reader.u8()?);
            let mut vlans = Vec::new();
            vlans.try_reserve_exact(count).map_err(io::Error::other)?;
            for _ in 0..count {
                vlans.push(reader.u16()?);
            }
            let (limits, requested) = read_trailer(reader)?;
            let probe =
                PvstProbe::new(source_mac, root_mac, &vlans, limits).map_err(invalid_input)?;
            Ok((Intent::pvst(&probe, acknowledgement)?, requested))
        }
        _ => Err(crate::wire::invalid_record()),
    }
}

fn decode_cdp_and_lldp(
    tag: u8,
    source_mac: MacAddress,
    reader: &mut Reader<'_>,
) -> io::Result<(Intent, Instant)> {
    match tag {
        50 => {
            let acknowledgement = read_acknowledgement(reader)?;
            let version = reader.u8()?;
            let hold_seconds = reader.u8()?;
            let device = crate::buffer::copy(reader.u8_slice()?)?;
            let port = crate::buffer::copy(reader.u8_slice()?)?;
            let capabilities = reader.u32()?;
            let address = read_optional_ipv4(reader)?;
            let software = read_optional_bytes(reader)?;
            let platform = read_optional_bytes(reader)?;
            let send_count = reader.u8()?;
            let (limits, requested) = read_trailer(reader)?;
            let mut profile = CdpProfile::new(&device, &port)
                .and_then(|profile| profile.with_version(version))
                .map_err(invalid_input)?
                .with_hold_seconds(hold_seconds)
                .with_capabilities(capabilities);
            if let Some(address) = address {
                profile = profile.with_address(address);
            }
            if let Some(software) = software {
                profile = profile.with_software(&software).map_err(invalid_input)?;
            }
            if let Some(platform) = platform {
                profile = profile.with_platform(&platform).map_err(invalid_input)?;
            }
            let probe = CdpRefreshProbe::new(source_mac, profile, send_count, limits)
                .map_err(invalid_input)?;
            Ok((Intent::cdp_refresh(&probe, acknowledgement)?, requested))
        }
        51 => {
            let acknowledgement = read_acknowledgement(reader)?;
            let port_id = crate::buffer::copy(reader.u8_slice()?)?;
            let ttl_seconds = reader.u16()?;
            let application = match reader.u8()? {
                1 => LldpMedApplication::Voice,
                2 => LldpMedApplication::VoiceSignaling,
                _ => return Err(crate::wire::invalid_record()),
            };
            let tagged = reader.bool()?;
            let vlan = reader.u16()?;
            let priority = reader.u8()?;
            let dscp = reader.u8()?;
            let send_count = reader.u8()?;
            let (limits, requested) = read_trailer(reader)?;
            let profile = LldpMedProfile::new(
                &port_id,
                ttl_seconds,
                application,
                tagged,
                vlan,
                priority,
                dscp,
            )
            .map_err(invalid_input)?;
            let probe = LldpMedProbe::new(source_mac, profile, send_count, limits)
                .map_err(invalid_input)?;
            Ok((Intent::lldp_med(&probe, acknowledgement)?, requested))
        }
        _ => Err(crate::wire::invalid_record()),
    }
}

fn decode_dcbx(
    tag: u8,
    source_mac: MacAddress,
    reader: &mut Reader<'_>,
) -> io::Result<(Intent, Instant)> {
    match tag {
        52 => {
            let acknowledgement = read_acknowledgement(reader)?;
            let port_id = crate::buffer::copy(reader.u8_slice()?)?;
            let ttl_seconds = reader.u16()?;
            let ets = DcbxEts::new(
                reader.bool()?,
                reader.bool()?,
                reader.u8()?,
                reader.array::<8>()?,
                reader.array::<8>()?,
                read_dcbx_algorithms(reader)?,
            )
            .map_err(invalid_input)?;
            let pfc = DcbxPfc::new(reader.bool()?, reader.bool()?, reader.u8()?, reader.u8()?)
                .map_err(invalid_input)?;
            let count = usize::from(reader.u8()?);
            let mut applications = Vec::new();
            applications
                .try_reserve_exact(count)
                .map_err(io::Error::other)?;
            for _ in 0..count {
                applications.push(
                    DcbxApplication::new(
                        reader.u8()?,
                        read_dcbx_selector(reader.u8()?)?,
                        reader.u16()?,
                    )
                    .map_err(invalid_input)?,
                );
            }
            let send_count = reader.u8()?;
            let (limits, requested) = read_trailer(reader)?;
            let profile = DcbxProfile::new(&port_id, ttl_seconds, ets, pfc, applications)
                .map_err(invalid_input)?;
            let probe =
                DcbxProbe::new(source_mac, profile, send_count, limits).map_err(invalid_input)?;
            Ok((Intent::dcbx(&probe, acknowledgement)?, requested))
        }
        _ => Err(crate::wire::invalid_record()),
    }
}

fn decode_hsrp(
    tag: u8,
    source_mac: MacAddress,
    reader: &mut Reader<'_>,
) -> io::Result<(Intent, Instant)> {
    match tag {
        53 => {
            let acknowledgement = read_acknowledgement(reader)?;
            let use_virtual_mac = reader.bool()?;
            let source_ip = reader.ipv4()?;
            let profile = HsrpAdvertisementProfile::new(
                reader.ipv4()?,
                reader.u8()?,
                reader.u8()?,
                reader.u8()?,
                reader.u8()?,
                read_hsrp_opcode(reader.u8()?)?,
                read_hsrp_state(reader.u8()?)?,
                reader.array::<8>()?,
            )
            .map_err(invalid_input)?;
            let repetitions =
                NonZeroU8::new(reader.u8()?).ok_or_else(crate::wire::invalid_record)?;
            let interval = Duration::from_millis(u64::from(reader.u32()?));
            let (limits, requested) = read_trailer(reader)?;
            let frame_source = if use_virtual_mac {
                MacAddress::new([0, 0, 0x0c, 0x07, 0xac, profile.group()])
                    .map_err(io::Error::other)?
            } else {
                source_mac
            };
            let probe = HsrpAdvertisementProbe::new(
                frame_source,
                source_ip,
                profile,
                repetitions,
                interval,
                limits,
            )
            .map_err(invalid_input)?;
            Ok((
                Intent::hsrp_advertisement(&probe, source_mac, acknowledgement)?,
                requested,
            ))
        }
        _ => Err(crate::wire::invalid_record()),
    }
}

fn decode_vrrp(
    tag: u8,
    source_mac: MacAddress,
    reader: &mut Reader<'_>,
) -> io::Result<(Intent, Instant)> {
    match tag {
        54 => {
            let acknowledgement = read_acknowledgement(reader)?;
            let family = reader.u8()?;
            match family {
                4 => {
                    let source = reader.ipv4()?;
                    let count = usize::from(reader.u8()?);
                    let mut addresses = Vec::new();
                    addresses
                        .try_reserve_exact(count)
                        .map_err(io::Error::other)?;
                    for _ in 0..count {
                        addresses.push(reader.ipv4()?);
                    }
                    let vrid =
                        NonZeroU8::new(reader.u8()?).ok_or_else(crate::wire::invalid_record)?;
                    let priority = reader.u8()?;
                    let interval =
                        NonZeroU16::new(reader.u16()?).ok_or_else(crate::wire::invalid_record)?;
                    let repetitions =
                        NonZeroU8::new(reader.u8()?).ok_or_else(crate::wire::invalid_record)?;
                    let send_interval = Duration::from_millis(u64::from(reader.u32()?));
                    let (limits, requested) = read_trailer(reader)?;
                    let probe = VrrpV3Probe::ipv4(
                        source,
                        vrid,
                        priority,
                        interval,
                        &addresses,
                        repetitions,
                        send_interval,
                        limits,
                    )
                    .map_err(invalid_input)?;
                    Ok((
                        Intent::vrrp_v3(&probe, source_mac, acknowledgement)?,
                        requested,
                    ))
                }
                6 => {
                    let source = reader.ipv6()?;
                    let count = usize::from(reader.u8()?);
                    let mut addresses = Vec::new();
                    addresses
                        .try_reserve_exact(count)
                        .map_err(io::Error::other)?;
                    for _ in 0..count {
                        addresses.push(reader.ipv6()?);
                    }
                    let vrid =
                        NonZeroU8::new(reader.u8()?).ok_or_else(crate::wire::invalid_record)?;
                    let priority = reader.u8()?;
                    let interval =
                        NonZeroU16::new(reader.u16()?).ok_or_else(crate::wire::invalid_record)?;
                    let repetitions =
                        NonZeroU8::new(reader.u8()?).ok_or_else(crate::wire::invalid_record)?;
                    let send_interval = Duration::from_millis(u64::from(reader.u32()?));
                    let (limits, requested) = read_trailer(reader)?;
                    let probe = VrrpV3Probe::ipv6(
                        source,
                        vrid,
                        priority,
                        interval,
                        &addresses,
                        repetitions,
                        send_interval,
                        limits,
                    )
                    .map_err(invalid_input)?;
                    Ok((
                        Intent::vrrp_v3(&probe, source_mac, acknowledgement)?,
                        requested,
                    ))
                }
                _ => Err(crate::wire::invalid_record()),
            }
        }
        _ => Err(crate::wire::invalid_record()),
    }
}

fn decode_glbp(
    tag: u8,
    source_mac: MacAddress,
    reader: &mut Reader<'_>,
) -> io::Result<(Intent, Instant)> {
    match tag {
        55 => {
            let group = reader.bool()?.then(|| reader.u16()).transpose()?;
            let (limits, requested) = read_trailer(reader)?;
            if group.is_some_and(|value| value > 1023) {
                return Err(crate::wire::invalid_record());
            }
            let monitor = GlbpMonitor::new(group, limits);
            Ok((Intent::glbp_monitor(source_mac, &monitor), requested))
        }
        56 => {
            let acknowledgement = read_acknowledgement(reader)?;
            let source_ip = reader.ipv4()?;
            let profile = GlbpProfile::new(
                reader.u16()?,
                reader.ipv4()?,
                read_glbp_state(reader.u8()?)?,
                reader.u8()?,
                reader.u32()?,
                reader.u32()?,
                reader.u16()?,
                reader.u16()?,
            )
            .map_err(invalid_input)?;
            let repetitions =
                NonZeroU8::new(reader.u8()?).ok_or_else(crate::wire::invalid_record)?;
            let (limits, requested) = read_trailer(reader)?;
            let probe = GlbpProbe::new(source_mac, source_ip, profile, repetitions, limits)
                .map_err(invalid_input)?;
            Ok((Intent::glbp_probe(&probe, acknowledgement)?, requested))
        }
        _ => Err(crate::wire::invalid_record()),
    }
}

fn decode_lacp_and_pagp(
    tag: u8,
    source_mac: MacAddress,
    reader: &mut Reader<'_>,
) -> io::Result<(Intent, Instant)> {
    match tag {
        57 => {
            let acknowledgement = read_acknowledgement(reader)?;
            let actor = read_lacp_participant(reader)?;
            let partner = read_lacp_participant(reader)?;
            let collector_max_delay = reader.u16()?;
            let repetitions =
                NonZeroU8::new(reader.u8()?).ok_or_else(crate::wire::invalid_record)?;
            let interval = Duration::from_millis(u64::from(reader.u16()?));
            let (limits, requested) = read_trailer(reader)?;
            let probe = LacpProbe::new(
                source_mac,
                actor,
                partner,
                collector_max_delay,
                repetitions,
                interval,
                limits,
            )
            .map_err(invalid_input)?;
            Ok((Intent::lacp(&probe, acknowledgement)?, requested))
        }
        58 => {
            let acknowledgement = read_acknowledgement(reader)?;
            let flags = read_pagp_flags(reader.u8()?)?;
            let local = read_pagp_participant(reader)?;
            let partner = reader
                .bool()?
                .then(|| read_pagp_participant(reader))
                .transpose()?;
            let partner_count = reader.u16()?;
            let repetitions =
                NonZeroU8::new(reader.u8()?).ok_or_else(crate::wire::invalid_record)?;
            let interval = Duration::from_millis(u64::from(reader.u16()?));
            let (limits, requested) = read_trailer(reader)?;
            let probe = PagpProbe::new(
                source_mac,
                flags,
                local,
                partner,
                partner_count,
                repetitions,
                interval,
                limits,
            )
            .map_err(invalid_input)?;
            Ok((Intent::pagp(&probe, acknowledgement)?, requested))
        }
        _ => Err(crate::wire::invalid_record()),
    }
}

fn decode_udld(
    tag: u8,
    source_mac: MacAddress,
    reader: &mut Reader<'_>,
) -> io::Result<(Intent, Instant)> {
    match tag {
        59 => {
            let acknowledgement = read_acknowledgement(reader)?;
            let opcode = match reader.u8()? {
                1 => UdldOpcode::Probe,
                2 => UdldOpcode::Echo,
                _ => return Err(crate::wire::invalid_record()),
            };
            let flags = read_udld_flags(reader.u8()?)?;
            let local = read_udld_identity(reader)?;
            let device_name = crate::buffer::copy(reader.u8_slice()?)?;
            let echo_peer = reader
                .bool()?
                .then(|| read_udld_identity(reader))
                .transpose()?;
            let message_interval =
                NonZeroU8::new(reader.u8()?).ok_or_else(crate::wire::invalid_record)?;
            let timeout_interval = reader
                .bool()?
                .then(|| {
                    reader.u8().and_then(|value| {
                        NonZeroU8::new(value).ok_or_else(crate::wire::invalid_record)
                    })
                })
                .transpose()?;
            let initial_sequence =
                NonZeroU32::new(reader.u32()?).ok_or_else(crate::wire::invalid_record)?;
            let repetitions =
                NonZeroU8::new(reader.u8()?).ok_or_else(crate::wire::invalid_record)?;
            let interval = Duration::from_millis(u64::from(reader.u16()?));
            let (limits, requested) = read_trailer(reader)?;
            let probe = UdldProbe::new(
                source_mac,
                opcode,
                flags,
                local,
                &device_name,
                echo_peer,
                message_interval,
                timeout_interval,
                initial_sequence,
                repetitions,
                interval,
                limits,
            )
            .map_err(invalid_input)?;
            Ok((Intent::udld(&probe, acknowledgement)?, requested))
        }
        _ => Err(crate::wire::invalid_record()),
    }
}

fn decode_access_and_switching(
    tag: u8,
    source_mac: MacAddress,
    reader: &mut Reader<'_>,
) -> io::Result<(Intent, Instant)> {
    match tag {
        60 => {
            let acknowledgement = read_acknowledgement(reader)?;
            let (limits, requested) = read_trailer(reader)?;
            let probe = MkaPostureProbe::new(source_mac, limits).map_err(invalid_input)?;
            Ok((Intent::mka_posture(&probe, acknowledgement)?, requested))
        }
        61 => {
            let authenticator = reader.mac()?;
            let supplicant = reader.mac()?;
            let direction = read_eapol_key_direction(reader.u8()?)?;
            let (limits, requested) = read_trailer(reader)?;
            let monitor = EapolKeyMonitor::new(authenticator, supplicant, direction, limits)
                .map_err(invalid_input)?;
            Ok((Intent::eapol_key_monitor(source_mac, &monitor), requested))
        }
        62 => {
            let acknowledgement = read_acknowledgement(reader)?;
            let authenticator = reader.mac()?;
            let supplicant = reader.mac()?;
            let direction = read_eapol_key_direction(reader.u8()?)?;
            let eapol_length = usize::from(reader.u16()?);
            let eapol = reader.take(eapol_length)?;
            let (limits, requested) = read_trailer(reader)?;
            let probe =
                EapolKeyRelayProbe::from_eapol(authenticator, supplicant, direction, eapol, limits)
                    .map_err(invalid_input)?;
            Ok((
                Intent::eapol_key_relay(source_mac, &probe, acknowledgement)?,
                requested,
            ))
        }
        63 => {
            let service_name = crate::buffer::copy(reader.u8_slice()?)?;
            let host_unique = reader.array::<16>()?;
            let (limits, requested) = read_trailer(reader)?;
            let probe =
                PppoeDiscoveryProbe::new(source_mac, &service_name, host_unique, None, limits)
                    .map_err(invalid_input)?;
            Ok((Intent::pppoe_discovery(&probe)?, requested))
        }
        64 => {
            let acknowledgement = read_acknowledgement(reader)?;
            let peer = reader.mac()?;
            let version = match reader.u8()? {
                1 => VtpVersion::One,
                2 => VtpVersion::Two,
                _ => return Err(crate::wire::invalid_record()),
            };
            let domain = crate::buffer::copy(reader.u8_slice()?)?;
            let revision = reader.u32()?;
            let start_value = reader.u16()?;
            let (limits, requested) = read_trailer(reader)?;
            let probe = VtpDatabaseRequestProbe::from_fields(
                source_mac,
                peer,
                version,
                &domain,
                revision,
                start_value,
                limits,
            )
            .map_err(invalid_input)?;
            Ok((
                Intent::vtp_database_request(&probe, acknowledgement)?,
                requested,
            ))
        }
        _ => Err(crate::wire::invalid_record()),
    }
}
