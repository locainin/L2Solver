//! Execute finite RA Guard, tagged ARP, `DHCPv6` Shield, and neighbor override assessments

#[cfg(target_os = "linux")]
use std::{io, time::Duration};

use crate::{
    Dhcpv6ShieldArgs, NeighborOverrideArgs, RaGuardArgs, TaggedArpArgs,
    runner::define_interface_probe,
};
#[cfg(target_os = "linux")]
use crate::{
    Dhcpv6ShieldMessage, Error, preflight::require_acknowledgements,
    session_options::select_link_local_source,
};

define_interface_probe! {
    run: run_ra_guard,
    runner: RaGuardRunner,
    args: RaGuardArgs,
    operation: "ra_guard_assess",
    plan: l2_active::router::RaGuardAssessment,
    report: l2_active::RunSummary,
    prepare: |options, info, limits| {
        require_acknowledgements(
            options.allow_ra_guard,
            options.dedicated_interface,
            "RA Guard assessment",
        )?;
        let source_ip = select_link_local_source(info, options.source_ip, "RA Guard")?;
        let source_mac = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        l2_active::router::RaGuardAssessment::new(
            source_mac,
            source_ip,
            options.prefix,
            options.prefix_len,
            Duration::from_secs(u64::from(options.router_lifetime_seconds)),
            Duration::from_secs(u64::from(options.valid_lifetime_seconds)),
            Duration::from_secs(u64::from(options.preferred_lifetime_seconds)),
            limits,
        )
        .map_err(Error::encoding)
    },
    open_consented: |options| (options.allow_ra_guard, options.dedicated_interface),
    write: |options, info, plan, report, close_error, format, output| {
        crate::state_assessment_output::write_ra_guard(
            options,
            info.vlan(),
            plan,
            report,
            close_error,
            format,
            output,
        )
    },
}

define_interface_probe! {
    run: run_tagged_arp,
    runner: TaggedArpRunner,
    args: TaggedArpArgs,
    operation: "tagged_arp_assess",
    plan: l2_active::dot1q::TaggedArpAssessment,
    report: l2_active::RunSummary,
    prepare: |options, info, limits| {
        require_acknowledgements(
            options.allow_tagged_arp,
            options.dedicated_interface,
            "tagged ARP assessment",
        )?;
        if info.vlan().is_some() {
            return Err(Error::Scope(io::Error::new(
                io::ErrorKind::Unsupported,
                "explicit tagged ARP transmission requires a non-VLAN interface",
            )));
        }
        // Both addresses must be distinct on-link hosts under the same assigned interface scope
        l2_active_linux::select_arp_source(info, None, options.claimed_ip).map_err(Error::Scope)?;
        l2_active_linux::select_arp_source(info, None, options.target_ip).map_err(Error::Scope)?;
        let assessor_mac = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        l2_active::dot1q::TaggedArpAssessment::new(
            assessor_mac,
            options.legitimate_owner_mac,
            options.target_mac,
            options.claimed_ip,
            options.target_ip,
            options.vlan,
            limits,
        )
        .map_err(Error::encoding)
    },
    open_consented: |options| (options.allow_tagged_arp, options.dedicated_interface),
    write: |options, info, plan, report, close_error, format, output| {
        crate::state_assessment_output::write_tagged_arp(
            options,
            info.vlan(),
            plan,
            report,
            close_error,
            format,
            output,
        )
    },
}

define_interface_probe! {
    run: run_dhcpv6_shield,
    runner: Dhcpv6ShieldRunner,
    args: Dhcpv6ShieldArgs,
    operation: "dhcpv6_shield_assess",
    plan: l2_active::dhcpv6::Dhcpv6ShieldAssessment,
    report: l2_active::RunSummary,
    prepare: |options, info, limits| {
        require_acknowledgements(
            options.allow_dhcpv6_shield,
            options.dedicated_interface,
            "DHCPv6 Shield assessment",
        )?;
        let message = match options.message {
            Dhcpv6ShieldMessage::Advertise => l2_active::dhcpv6::Dhcpv6ServerMessage::Advertise,
            Dhcpv6ShieldMessage::Reply => l2_active::dhcpv6::Dhcpv6ServerMessage::Reply,
        };
        let client = l2_active::dhcpv6::Dhcpv6ClientTransaction::new(
            options.transaction,
            options.client_duid.as_bytes(),
            options.iaid,
        )
        .map_err(Error::encoding)?;
        let server_mac = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        l2_active::dhcpv6::Dhcpv6ShieldAssessment::new(
            message,
            client,
            server_mac,
            options.server_ip,
            options.server_duid.as_bytes(),
            options.client_mac,
            options.client_ip,
            options.offered_address,
            Duration::from_secs(u64::from(options.preferred_lifetime_seconds)),
            Duration::from_secs(u64::from(options.valid_lifetime_seconds)),
            limits,
        )
        .map_err(Error::encoding)
    },
    open_consented: |options| (options.allow_dhcpv6_shield, options.dedicated_interface),
    write: |options, info, plan, report, close_error, format, output| {
        crate::state_assessment_output::write_dhcpv6_shield(
            options,
            info.vlan(),
            plan,
            report,
            close_error,
            format,
            output,
        )
    },
}

define_interface_probe! {
    run: run_neighbor_override,
    runner: NeighborOverrideRunner,
    args: NeighborOverrideArgs,
    operation: "neighbor_override_assess",
    plan: l2_active::NeighborOverrideAssessment,
    report: l2_active::RunSummary,
    prepare: |options, info, limits| {
        require_acknowledgements(
            options.allow_neighbor_override,
            options.dedicated_interface,
            "neighbor override assessment",
        )?;
        let claimant_mac = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        l2_active::NeighborOverrideAssessment::new(
            options.observer_mac,
            options.observer_ip,
            options.prefix_len,
            options.target_ip,
            claimant_mac,
            options.legitimate_owner_mac,
            limits,
        )
        .map_err(Error::encoding)
    },
    open_consented: |options| (options.allow_neighbor_override, options.dedicated_interface),
    write: |options, info, plan, report, close_error, format, output| {
        crate::state_assessment_output::write_neighbor_override(
            options,
            info.vlan(),
            plan,
            report,
            close_error,
            format,
            output,
        )
    },
}
