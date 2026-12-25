//! Execute typed first-hop advertisement and GLBP observation assessments

#[cfg(target_os = "linux")]
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

#[cfg(target_os = "linux")]
use crate::{
    Error, GlbpStateArg, HsrpOpcodeArg, HsrpStateArg, preflight::require_acknowledgements,
    session_options::select_link_local_source,
};
use crate::{
    GlbpAdvertiseArgs, GlbpObserveArgs, HsrpAdvertiseArgs, VrrpAdvertiseArgs,
    runner::{define_interface_probe, define_observer},
};

define_interface_probe! {
    run: run_hsrp,
    runner: HsrpRunner,
    args: HsrpAdvertiseArgs,
    operation: "hsrp_advertise",
    plan: l2_active::first_hop::hsrp::HsrpAdvertisementProbe,
    report: l2_active::first_hop::hsrp::HsrpReport,
    prepare: |options, info, limits| {
        require_acknowledgements(
            options.allow_hsrp_advertisement,
            options.dedicated_interface,
            "HSRP advertisement assessment",
        )?;
        let source_mac = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let source_ip =
            l2_active_linux::select_arp_source(info, options.source_ip, options.virtual_ip)
                .map_err(Error::Scope)?;
        let profile = l2_active::first_hop::hsrp::HsrpAdvertisementProfile::new(
            options.virtual_ip,
            options.group,
            options.hello_seconds,
            options.hold_seconds,
            options.priority,
            match options.opcode {
                HsrpOpcodeArg::Hello => l2_active::first_hop::hsrp::HsrpOpcode::Hello,
                HsrpOpcodeArg::Coup => l2_active::first_hop::hsrp::HsrpOpcode::Coup,
                HsrpOpcodeArg::Resign => l2_active::first_hop::hsrp::HsrpOpcode::Resign,
            },
            match options.state {
                HsrpStateArg::Speak => l2_active::first_hop::hsrp::HsrpState::Speak,
                HsrpStateArg::Standby => l2_active::first_hop::hsrp::HsrpState::Standby,
                HsrpStateArg::Active => l2_active::first_hop::hsrp::HsrpState::Active,
            },
            crate::hsrp_probe::authentication_file(options.authentication_file.as_deref())?,
        )
        .map_err(Error::encoding)?;
        l2_active::first_hop::hsrp::HsrpAdvertisementProbe::new(
            source_mac,
            source_ip,
            profile,
            options.sends,
            Duration::from_millis(u64::from(options.interval_ms)),
            limits,
        )
        .map_err(Error::encoding)
    },
    open_consented: |options| (options.allow_hsrp_advertisement, options.dedicated_interface),
    write: |options, info, plan, report, close_error, format, output| {
        crate::first_hop_extended_output::write_hsrp(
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
    run: run_vrrp,
    runner: VrrpRunner,
    args: VrrpAdvertiseArgs,
    operation: "vrrp_v3_advertise",
    plan: l2_active::first_hop::vrrp::VrrpV3Probe,
    report: l2_active::first_hop::vrrp::VrrpProbeReport,
    prepare: |options, info, limits| {
        require_acknowledgements(
            options.allow_vrrp_advertisement,
            options.dedicated_interface,
            "VRRPv3 advertisement assessment",
        )?;
        let send_interval = Duration::from_millis(u64::from(options.interval_ms));
        match options.virtual_ip.first().copied() {
            Some(IpAddr::V4(first)) => {
                let addresses = ipv4_addresses(&options.virtual_ip)?;
                let explicit = match options.source_ip {
                    Some(IpAddr::V4(value)) => Some(value),
                    Some(IpAddr::V6(_)) => return Err(family_error()),
                    None => None,
                };
                let source = l2_active_linux::select_ipv4_source(info, explicit, first)
                    .map_err(Error::Scope)?;
                l2_active::first_hop::vrrp::VrrpV3Probe::ipv4(
                    source,
                    options.vrid,
                    options.priority,
                    options.advertisement_interval_cs,
                    &addresses,
                    options.sends,
                    send_interval,
                    limits,
                )
                .map_err(Error::encoding)
            }
            Some(IpAddr::V6(_)) => {
                let addresses = ipv6_addresses(&options.virtual_ip)?;
                let explicit = match options.source_ip {
                    Some(IpAddr::V6(value)) => Some(value),
                    Some(IpAddr::V4(_)) => return Err(family_error()),
                    None => None,
                };
                let source = select_link_local_source(info, explicit, "VRRPv3 IPv6")?;
                l2_active::first_hop::vrrp::VrrpV3Probe::ipv6(
                    source,
                    options.vrid,
                    options.priority,
                    options.advertisement_interval_cs,
                    &addresses,
                    options.sends,
                    send_interval,
                    limits,
                )
                .map_err(Error::encoding)
            }
            None => Err(family_error()),
        }
    },
    open_consented: |options| (options.allow_vrrp_advertisement, options.dedicated_interface),
    write: |options, info, plan, report, close_error, format, output| {
        crate::first_hop_extended_output::write_vrrp(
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

define_observer! {
    run: observe_glbp,
    runner: GlbpMonitorRunner,
    args: GlbpObserveArgs,
    operation: "glbp_observe",
    observe: |options| &options.observe,
    plan: l2_active::first_hop::glbp::GlbpMonitor,
    report: l2_active::first_hop::glbp::GlbpReport,
    build: |options, prepared| {
        Ok(l2_active::first_hop::glbp::GlbpMonitor::new(
            options.group,
            prepared.limits,
        ))
    },
    open: |options, prepared, plan, cancelled| {
        l2_active_linux::HelperLink::open_extended(
            &prepared.helper,
            &options.observe.scope.interface,
            &prepared.info,
            plan,
            None,
            prepared.deadline,
            cancelled,
        )
    },
    write: |options, context, report, format, output| {
        crate::first_hop_extended_output::write_glbp_monitor(
            context,
            options.group,
            report,
            format,
            output,
        )
    },
}

define_interface_probe! {
    run: run_glbp,
    runner: GlbpRunner,
    args: GlbpAdvertiseArgs,
    operation: "glbp_advertise",
    plan: l2_active::first_hop::glbp::GlbpProbe,
    report: l2_active::first_hop::glbp::GlbpReport,
    prepare: |options, info, limits| {
        require_acknowledgements(
            options.allow_glbp_advertisement,
            options.dedicated_interface,
            "GLBP advertisement assessment",
        )?;
        let source_mac = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let source_ip =
            l2_active_linux::select_arp_source(info, options.source_ip, options.virtual_ip)
                .map_err(Error::Scope)?;
        let profile = l2_active::first_hop::glbp::GlbpProfile::new(
            options.group,
            options.virtual_ip,
            match options.state {
                GlbpStateArg::Speak => l2_active::first_hop::glbp::GlbpGatewayState::Speak,
                GlbpStateArg::Active => l2_active::first_hop::glbp::GlbpGatewayState::Active,
            },
            options.priority,
            options.hello_ms,
            options.hold_ms,
            options.redirect_seconds,
            options.forwarder_timeout_seconds,
        )
        .map_err(Error::encoding)?;
        l2_active::first_hop::glbp::GlbpProbe::new(
            source_mac,
            source_ip,
            profile,
            options.sends,
            limits,
        )
        .map_err(Error::encoding)
    },
    open_consented: |options| (options.allow_glbp_advertisement, options.dedicated_interface),
    write: |options, info, plan, report, close_error, format, output| {
        crate::first_hop_extended_output::write_glbp_probe(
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

#[cfg(target_os = "linux")]
fn ipv4_addresses(values: &[IpAddr]) -> Result<Vec<Ipv4Addr>, Error> {
    values
        .iter()
        .map(|value| match value {
            IpAddr::V4(value) => Ok(*value),
            IpAddr::V6(_) => Err(family_error()),
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn ipv6_addresses(values: &[IpAddr]) -> Result<Vec<Ipv6Addr>, Error> {
    values
        .iter()
        .map(|value| match value {
            IpAddr::V6(value) => Ok(*value),
            IpAddr::V4(_) => Err(family_error()),
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn family_error() -> Error {
    Error::Scope(io::Error::new(
        io::ErrorKind::InvalidInput,
        "VRRPv3 source and virtual addresses must use one IP family",
    ))
}
