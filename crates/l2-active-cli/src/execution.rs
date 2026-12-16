//! Execute only explicitly scoped native operations

use std::{
    io::Write,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use super::{
    ActiveArgs, ActiveCommand, ArpCommand, CanaryCommand, DhcpCommand, DiscoveryCommand,
    Dot1xCommand, DtpCommand, Error, GlbpCommand, HsrpCommand, IslCommand, LinkControlCommand,
    MplsCommand, NdpCommand, PppoeCommand, StpCommand, VlanCommand, VrrpCommand, VtpCommand,
    VxlanCommand, capabilities, cdp_probe, dhcp_active, dhcp_probe, dhcp_release, dhcpv6_probe,
    dot1x_probe, dot1x_relay, dtp_probe, eapol_key_relay, first_hop_probe, hsrp_probe,
    interface_capabilities, isl_probe, listen_probe, mka_probe, mpls_probe, ndp_probe, pppoe_probe,
    preflight::{self, HelperStage, PreflightStop},
    probe, router_probe, stp_probe, switching_probe, vtp_acquire, vtp_probe, vxlan_probe,
};

#[cfg(target_os = "linux")]
use super::{arp_lab, canary_assess};

/// Process outcome that the main application can map to its own exit policy
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActiveOutcome {
    /// The operation completed within the declared scope
    Completed,
    /// The evidence or bounded observation was incomplete
    Incomplete,
    /// An observed value differed from an explicitly supplied expectation
    Findings,
    /// The operation was cancelled
    Cancelled,
}

/// Install the process Ctrl-C handler and execute one active command
///
/// This is intended for a process that has not installed another Ctrl-C
/// handler. Embedding applications can instead call [`execute`] with their
/// existing cancellation token
///
/// # Errors
/// Returns an error if signal installation or command execution fails
pub fn execute_process(args: &ActiveArgs, output: &mut impl Write) -> Result<ActiveOutcome, Error> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&cancelled);
    ctrlc::set_handler(move || signal.store(true, Ordering::Release)).map_err(Error::Signal)?;
    execute(args, &cancelled, output)
}

/// Execute an active command using an externally controlled cancellation token
///
/// On Linux, the host must not ignore `SIGCHLD` or set `SA_NOCLDWAIT`, and no other
/// waiter may reap helper children. Keep this policy while helpers or their
/// asynchronous cleanup are active. The ignored-signal case is checked at
/// launch; other violations cannot be detected reliably
///
/// # Errors
/// Returns a typed error for discovery, scope, helper, or output failures
pub fn execute(
    args: &ActiveArgs,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let format = args.format;
    match &args.command {
        ActiveCommand::Capabilities(options) => {
            query_capabilities(options, format, cancelled, output)
        }
        ActiveCommand::Arp { command } => execute_arp(command, format, cancelled, output),
        ActiveCommand::Dhcp { command } => execute_dhcp(command, format, cancelled, output),
        ActiveCommand::Ndp { command } => execute_ndp(command, format, cancelled, output),
        ActiveCommand::Stp { command } => execute_stp(command, format, cancelled, output),
        ActiveCommand::Discovery { command } => {
            execute_discovery(command, format, cancelled, output)
        }
        ActiveCommand::Link { command } => execute_link(command, format, cancelled, output),
        ActiveCommand::Dot1x { command } => execute_dot1x(command, format, cancelled, output),
        ActiveCommand::Vrrp {
            command: VrrpCommand::Observe(options),
        } => first_hop_probe::vrrp(options, format, cancelled, output).map_err(Error::codes_only),
        ActiveCommand::Vrrp {
            command: VrrpCommand::Advertise(options),
        } => crate::first_hop_extended_probe::run_vrrp(options, format, cancelled, output),
        ActiveCommand::Hsrp { command } => execute_hsrp(command, format, cancelled, output),
        ActiveCommand::Glbp {
            command: GlbpCommand::Observe(options),
        } => crate::first_hop_extended_probe::observe_glbp(options, format, cancelled, output)
            .map_err(Error::codes_only),
        ActiveCommand::Glbp {
            command: GlbpCommand::Advertise(options),
        } => crate::first_hop_extended_probe::run_glbp(options, format, cancelled, output),
        ActiveCommand::Vlan {
            command: VlanCommand::Assess(options),
        } => super::vlan_assessment::run(options, format, cancelled, output)
            .map_err(Error::codes_only),
        ActiveCommand::Vlan {
            command: VlanCommand::ProviderQinq(options),
        } => super::provider_qinq::run(options, format, cancelled, output),
        ActiveCommand::Canary {
            command: CanaryCommand::Assess(options),
        } => execute_canary(options, format, cancelled, output),
        ActiveCommand::Dtp {
            command: DtpCommand::Observe(options),
        } => switching_probe::run(
            switching_probe::Kind::Dtp,
            options,
            format,
            cancelled,
            output,
        )
        .map_err(Error::codes_only),
        ActiveCommand::Dtp {
            command: DtpCommand::Negotiate(options),
        } => dtp_probe::run(options, format, cancelled, output),
        ActiveCommand::Vtp { command } => execute_vtp(command, format, cancelled, output),
        ActiveCommand::Isl {
            command: IslCommand::Observe(options),
        } => isl_probe::run(options, format, cancelled, output).map_err(Error::codes_only),
        ActiveCommand::Isl {
            command: IslCommand::Assess(options),
        } => isl_probe::run_active(options, args.format, cancelled, output),
        ActiveCommand::Pppoe {
            command: PppoeCommand::Discover(options),
        } => pppoe_probe::run(options, args.format, cancelled, output),
        ActiveCommand::Vxlan {
            command: VxlanCommand::Assess(options),
        } => vxlan_probe::run(options, args.format, cancelled, output),
        ActiveCommand::Mpls {
            command: MplsCommand::Observe(options),
        } => mpls_probe::run(options, args.format, cancelled, output).map_err(Error::codes_only),
        ActiveCommand::Mpls {
            command: MplsCommand::Probe(options),
        } => mpls_probe::run_active(options, args.format, cancelled, output),
        ActiveCommand::Mpls {
            command: MplsCommand::ProbeTcpSyn(options),
        } => mpls_probe::run_tcp_syn(options, args.format, cancelled, output),
        ActiveCommand::Mpls {
            command: MplsCommand::ProbeIcmpEcho(options),
        } => mpls_probe::run_icmp_echo(options, args.format, cancelled, output),
    }
}

fn execute_hsrp(
    command: &HsrpCommand,
    format: super::OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    match command {
        HsrpCommand::Observe(options) => {
            first_hop_probe::hsrp(options, format, cancelled, output).map_err(Error::codes_only)
        }
        HsrpCommand::ClaimActive(options) => hsrp_probe::run(options, format, cancelled, output),
        HsrpCommand::Advertise(options) => {
            crate::first_hop_extended_probe::run_hsrp(options, format, cancelled, output)
        }
    }
}

fn execute_stp(
    command: &StpCommand,
    format: super::OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    match command {
        StpCommand::Observe(options) => {
            listen_probe::run(listen_probe::Kind::Stp, options, format, cancelled, output)
        }
        StpCommand::GuardAssess(options) => stp_probe::run(options, format, cancelled, output),
        StpCommand::TcnAssess(options) => stp_probe::run_tcn(options, format, cancelled, output),
        StpCommand::LoadAssess(options) => stp_probe::run_load(options, format, cancelled, output),
        StpCommand::AlternateAssess(options) => {
            stp_probe::run_alternate(options, format, cancelled, output)
        }
        StpCommand::MstpAssess(options) => stp_probe::run_mstp(options, format, cancelled, output),
        StpCommand::PvstAssess(options) => stp_probe::run_pvst(options, format, cancelled, output),
    }
}

fn execute_discovery(
    command: &DiscoveryCommand,
    format: super::OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    match command {
        DiscoveryCommand::Observe(options) => listen_probe::run(
            listen_probe::Kind::Discovery,
            options,
            format,
            cancelled,
            output,
        ),
        DiscoveryCommand::AdvertiseCdp(options) => {
            cdp_probe::run(options, format, cancelled, output)
        }
        DiscoveryCommand::LoadCdp(options) => {
            cdp_probe::run_load(options, format, cancelled, output)
        }
        DiscoveryCommand::RefreshCdp(options) => {
            crate::discovery_extended_probe::run_cdp(options, format, cancelled, output)
        }
        DiscoveryCommand::AssessLldpMed(options) => {
            crate::discovery_extended_probe::run_lldp_med(options, format, cancelled, output)
        }
        DiscoveryCommand::AssessDcbx(options) => {
            crate::discovery_extended_probe::run_dcbx(options, format, cancelled, output)
        }
    }
}

fn execute_arp(
    command: &ArpCommand,
    format: super::OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    match command {
        ArpCommand::Probe(options) => probe::run(options, format, cancelled, output),
        ArpCommand::TaggedAssess(options) => {
            crate::state_assessment_probe::run_tagged_arp(options, format, cancelled, output)
        }
        #[cfg(target_os = "linux")]
        ArpCommand::Lab(options) => arp_lab::run(options, format, cancelled, output),
        #[cfg(not(target_os = "linux"))]
        ArpCommand::Lab(_) => Err(Error::Unsupported("arp_lab")),
    }
}

fn execute_canary(
    options: &super::CanaryAssessArgs,
    format: super::OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    #[cfg(target_os = "linux")]
    {
        canary_assess::run(options, format, cancelled, output)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (options, format, cancelled, output);
        Err(Error::Unsupported("canary_assess"))
    }
}

fn execute_dhcp(
    command: &DhcpCommand,
    format: super::OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    match command {
        DhcpCommand::Probe(options) => dhcp_probe::run(options, format, cancelled, output),
        DhcpCommand::Load(options) => dhcp_active::run_load(options, format, cancelled, output),
        DhcpCommand::ServerAssess(options) => {
            dhcp_active::run_server(options, format, cancelled, output)
        }
        DhcpCommand::ProbeV6(options) => dhcpv6_probe::run(options, format, cancelled, output),
        DhcpCommand::ShieldV6Assess(options) => {
            crate::state_assessment_probe::run_dhcpv6_shield(options, format, cancelled, output)
        }
        DhcpCommand::Release(options) => dhcp_release::run(options, format, cancelled, output),
    }
}

fn execute_ndp(
    command: &NdpCommand,
    format: super::OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    match command {
        NdpCommand::Probe(options) => ndp_probe::run(options, format, cancelled, output),
        NdpCommand::RouterProbe(options) => router_probe::run(options, format, cancelled, output),
        NdpCommand::RaGuardAssess(options) => {
            crate::state_assessment_probe::run_ra_guard(options, format, cancelled, output)
        }
        NdpCommand::OverrideAssess(options) => {
            crate::state_assessment_probe::run_neighbor_override(options, format, cancelled, output)
        }
    }
}

fn execute_link(
    command: &LinkControlCommand,
    format: super::OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    match command {
        LinkControlCommand::AssessLacp(options) => {
            crate::link_control_probe::run_lacp(options, format, cancelled, output)
        }
        LinkControlCommand::AssessPagp(options) => {
            crate::link_control_probe::run_pagp(options, format, cancelled, output)
        }
        LinkControlCommand::AssessUdld(options) => {
            crate::link_control_probe::run_udld(options, format, cancelled, output)
        }
    }
}

fn execute_dot1x(
    command: &Dot1xCommand,
    format: super::OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    match command {
        Dot1xCommand::Probe(options) => dot1x_probe::run(options, format, cancelled, output),
        Dot1xCommand::MkaPosture(options) => mka_probe::run(options, format, cancelled, output),
        Dot1xCommand::Relay(options) => dot1x_relay::run(options, format, cancelled, output),
        Dot1xCommand::KeyRelay(options) => eapol_key_relay::run(options, format, cancelled, output),
    }
}

fn execute_vtp(
    command: &VtpCommand,
    format: super::OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    match command {
        VtpCommand::Observe(options) => switching_probe::run(
            switching_probe::Kind::Vtp,
            options,
            format,
            cancelled,
            output,
        )
        .map_err(Error::codes_only),
        VtpCommand::Acquire(options) => vtp_acquire::run(options, format, cancelled, output),
        VtpCommand::AddVlan(options) => vtp_probe::run_add(options, format, cancelled, output),
        VtpCommand::DeleteVlan(options) => {
            vtp_probe::run_delete(options, format, cancelled, output)
        }
        VtpCommand::DeleteAllVlans(options) => {
            vtp_probe::run_delete_all(options, format, cancelled, output)
        }
    }
}

fn query_capabilities(
    options: &super::InterfaceArgs,
    format: super::OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    if cancelled.load(Ordering::Acquire) {
        return stopped_capabilities(options, format, output);
    }
    let Some(info) = preflight::cancelled_discovery(
        preflight::discover(&options.interface, cancelled),
        cancelled,
    )?
    else {
        return stopped_capabilities(options, format, output);
    };
    let Some(ethernet) = preflight::cancelled_discovery(
        l2_active_linux::ethernet_capabilities::discover(
            &options.interface,
            info.identity(),
            preflight::discovery_deadline()?,
            cancelled,
        )
        .map_err(Error::Discovery),
        cancelled,
    )?
    else {
        return stopped_capabilities(options, format, output);
    };
    let Some(wireless) = preflight::cancelled_discovery(
        interface_capabilities::discover(
            &options.interface,
            &info,
            preflight::discovery_deadline()?,
            cancelled,
        )
        .map_err(Error::Discovery),
        cancelled,
    )?
    else {
        return stopped_capabilities(options, format, output);
    };
    if cancelled.load(Ordering::Acquire) {
        return stopped_capabilities(options, format, output);
    }
    capabilities::write(&info, &wireless, ethernet, format, output)?;
    Ok(ActiveOutcome::Completed)
}

fn stopped_capabilities(
    options: &super::InterfaceArgs,
    format: super::OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    preflight::write_stopped(
        "capabilities",
        &options.interface,
        None,
        format,
        output,
        PreflightStop::Cancelled,
        HelperStage::NotStarted,
    )
}
