//! Discovery, first-hop, link-control, access, and switching extended OPEN decoders

use std::{
    io,
    num::{NonZeroU8, NonZeroU16, NonZeroU32},
    time::{Duration, Instant},
};

use l2_active::{
    discovery::{
        CdpProfile, CdpRefreshProbe, DcbxApplication, DcbxEts, DcbxPfc, DcbxProbe, DcbxProfile,
        LldpMedApplication, LldpMedProbe, LldpMedProfile,
    },
    dot1x::{EapolKeyMonitor, EapolKeyRelayProbe},
    first_hop::{
        glbp::{GlbpMonitor, GlbpProbe, GlbpProfile},
        hsrp::{HsrpAdvertisementProbe, HsrpAdvertisementProfile},
        vrrp::VrrpV3Probe,
    },
    lacp::LacpProbe,
    mka::MkaPostureProbe,
    pagp::PagpProbe,
    pppoe::PppoeDiscoveryProbe,
    switching::vtp::{VtpDatabaseRequestProbe, VtpVersion},
    udld::{UdldOpcode, UdldProbe},
};
use l2_core::MacAddress;

use crate::{
    intent::Intent,
    invalid_input,
    wire::{Reader, read_trailer},
};

use super::super::VrrpFamily;
use super::super::wire_helpers::{
    read_acknowledgement, read_dcbx_algorithms, read_dcbx_selector, read_eapol_key_direction,
    read_glbp_state, read_hsrp_opcode, read_hsrp_state, read_lacp_participant, read_optional_bytes,
    read_optional_ipv4, read_pagp_flags, read_pagp_participant, read_udld_flags,
    read_udld_identity,
};

pub(super) fn decode_cdp_and_lldp(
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

pub(super) fn decode_dcbx(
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
            let applications = reader.read_vec(|reader| {
                DcbxApplication::new(
                    reader.u8()?,
                    read_dcbx_selector(reader.u8()?)?,
                    reader.u16()?,
                )
                .map_err(invalid_input)
            })?;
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

pub(super) fn decode_hsrp(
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

pub(super) fn decode_vrrp(
    tag: u8,
    source_mac: MacAddress,
    reader: &mut Reader<'_>,
) -> io::Result<(Intent, Instant)> {
    if tag != 54 {
        return Err(crate::wire::invalid_record());
    }
    let acknowledgement = read_acknowledgement(reader)?;
    let family = match reader.u8()? {
        4 => VrrpFamily::Ipv4 {
            source: reader.ipv4()?,
            addresses: reader.read_vec(Reader::ipv4)?,
        },
        6 => VrrpFamily::Ipv6 {
            source: reader.ipv6()?,
            addresses: reader.read_vec(Reader::ipv6)?,
        },
        _ => return Err(crate::wire::invalid_record()),
    };
    let vrid = NonZeroU8::new(reader.u8()?).ok_or_else(crate::wire::invalid_record)?;
    let priority = reader.u8()?;
    let interval = NonZeroU16::new(reader.u16()?).ok_or_else(crate::wire::invalid_record)?;
    let repetitions = NonZeroU8::new(reader.u8()?).ok_or_else(crate::wire::invalid_record)?;
    let send_interval = Duration::from_millis(u64::from(reader.u32()?));
    let (limits, requested) = read_trailer(reader)?;
    let probe = match family {
        VrrpFamily::Ipv4 { source, addresses } => VrrpV3Probe::ipv4(
            source,
            vrid,
            priority,
            interval,
            &addresses,
            repetitions,
            send_interval,
            limits,
        ),
        VrrpFamily::Ipv6 { source, addresses } => VrrpV3Probe::ipv6(
            source,
            vrid,
            priority,
            interval,
            &addresses,
            repetitions,
            send_interval,
            limits,
        ),
    }
    .map_err(invalid_input)?;
    Ok((
        Intent::vrrp_v3(&probe, source_mac, acknowledgement)?,
        requested,
    ))
}

pub(super) fn decode_glbp(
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

pub(super) fn decode_lacp_and_pagp(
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

pub(super) fn decode_udld(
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

pub(super) fn decode_access_and_switching(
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
