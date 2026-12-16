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
    Dot1xCommand, DtpCommand, Error, HsrpCommand, MplsCommand, NdpCommand, ObserveCommand,
    StpCommand, VlanCommand, VrrpCommand, VtpCommand, capabilities, cdp_probe, dhcp_active,
    dhcp_probe, dhcp_release, dhcpv6_probe, dot1x_probe, dot1x_relay, dtp_probe, first_hop_probe,
    hsrp_probe, interface_capabilities, isl_probe, listen_probe, mpls_probe, ndp_probe,
    preflight::{self, HelperStage, PreflightStop},
    probe, router_probe, stp_probe, switching_probe, vtp_probe,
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
#[expect(
    clippy::too_many_lines,
    reason = "the top-level dispatcher keeps every typed CLI operation visible in one exhaustive match"
)]
pub fn execute(
    args: &ActiveArgs,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    match &args.command {
        ActiveCommand::Capabilities(options) => {
            query_capabilities(options, args.format, cancelled, output)
        }
        ActiveCommand::Arp { command } => execute_arp(command, args.format, cancelled, output),
        ActiveCommand::Dhcp {
            command: DhcpCommand::Probe(options),
        } => dhcp_probe::run(options, args.format, cancelled, output),
        ActiveCommand::Dhcp {
            command: DhcpCommand::Load(options),
        } => dhcp_active::run_load(options, args.format, cancelled, output),
        ActiveCommand::Dhcp {
            command: DhcpCommand::ServerAssess(options),
        } => dhcp_active::run_server(options, args.format, cancelled, output),
        ActiveCommand::Dhcp {
            command: DhcpCommand::ProbeV6(options),
        } => dhcpv6_probe::run(options, args.format, cancelled, output),
        ActiveCommand::Dhcp {
            command: DhcpCommand::Release(options),
        } => dhcp_release::run(options, args.format, cancelled, output),
        ActiveCommand::Ndp {
            command: NdpCommand::Probe(options),
        } => ndp_probe::run(options, args.format, cancelled, output),
        ActiveCommand::Ndp {
            command: NdpCommand::RouterProbe(options),
        } => router_probe::run(options, args.format, cancelled, output),
        ActiveCommand::Stp { command } => execute_stp(command, args.format, cancelled, output),
        ActiveCommand::Discovery { command } => {
            execute_discovery(command, args.format, cancelled, output)
        }
        ActiveCommand::Dot1x {
            command: Dot1xCommand::Probe(options),
        } => dot1x_probe::run(options, args.format, cancelled, output),
        ActiveCommand::Dot1x {
            command: Dot1xCommand::Relay(options),
        } => dot1x_relay::run(options, args.format, cancelled, output),
        ActiveCommand::Vrrp {
            command: VrrpCommand::Observe(options),
        } => first_hop_probe::vrrp(options, args.format, cancelled, output)
            .map_err(Error::codes_only),
        ActiveCommand::Hsrp { command } => execute_hsrp(command, args.format, cancelled, output),
        ActiveCommand::Vlan {
            command: VlanCommand::Assess(options),
        } => super::vlan_assessment::run(options, args.format, cancelled, output)
            .map_err(Error::codes_only),
        ActiveCommand::Canary {
            command: CanaryCommand::Assess(options),
        } => execute_canary(options, args.format, cancelled, output),
        ActiveCommand::Dtp {
            command: DtpCommand::Observe(options),
        } => switching_probe::run(
            switching_probe::Kind::Dtp,
            options,
            args.format,
            cancelled,
            output,
        )
        .map_err(Error::codes_only),
        ActiveCommand::Dtp {
            command: DtpCommand::Negotiate(options),
        } => dtp_probe::run(options, args.format, cancelled, output),
        ActiveCommand::Vtp {
            command: VtpCommand::Observe(options),
        } => switching_probe::run(
            switching_probe::Kind::Vtp,
            options,
            args.format,
            cancelled,
            output,
        )
        .map_err(Error::codes_only),
        ActiveCommand::Vtp {
            command: VtpCommand::AddVlan(options),
        } => vtp_probe::run_add(options, args.format, cancelled, output),
        ActiveCommand::Vtp {
            command: VtpCommand::DeleteVlan(options),
        } => vtp_probe::run_delete(options, args.format, cancelled, output),
        ActiveCommand::Vtp {
            command: VtpCommand::DeleteAllVlans(options),
        } => vtp_probe::run_delete_all(options, args.format, cancelled, output),
        ActiveCommand::Isl {
            command: ObserveCommand::Observe(options),
        } => isl_probe::run(options, args.format, cancelled, output).map_err(Error::codes_only),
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
