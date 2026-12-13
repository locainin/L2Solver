//! Execute only explicitly scoped native operations

use std::{
    io::Write,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use super::{
    ActiveArgs, ActiveCommand, ArpCommand, CanaryCommand, DhcpCommand, Dot1xCommand, Error,
    HsrpCommand, ListenCommand, MplsCommand, NdpCommand, ObserveCommand, VlanCommand, VrrpCommand,
    capabilities, dhcp_probe, dhcpv6_probe, dot1x_probe, first_hop_probe, interface_capabilities,
    isl_probe, listen_probe, mpls_probe, ndp_probe,
    preflight::{self, HelperStage, PreflightStop},
    probe, router_probe, switching_probe,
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
    match &args.command {
        ActiveCommand::Capabilities(options) => {
            query_capabilities(options, args.format, cancelled, output)
        }
        ActiveCommand::Arp { command } => execute_arp(command, args.format, cancelled, output),
        ActiveCommand::Dhcp {
            command: DhcpCommand::Probe(options),
        } => dhcp_probe::run(options, args.format, cancelled, output),
        ActiveCommand::Dhcp {
            command: DhcpCommand::ProbeV6(options),
        } => dhcpv6_probe::run(options, args.format, cancelled, output),
        ActiveCommand::Ndp {
            command: NdpCommand::Probe(options),
        } => ndp_probe::run(options, args.format, cancelled, output),
        ActiveCommand::Ndp {
            command: NdpCommand::RouterProbe(options),
        } => router_probe::run(options, args.format, cancelled, output),
        ActiveCommand::Stp {
            command: ListenCommand::Observe(options),
        } => listen_probe::run(
            listen_probe::Kind::Stp,
            options,
            args.format,
            cancelled,
            output,
        ),
        ActiveCommand::Discovery {
            command: ListenCommand::Observe(options),
        } => listen_probe::run(
            listen_probe::Kind::Discovery,
            options,
            args.format,
            cancelled,
            output,
        ),
        ActiveCommand::Dot1x {
            command: Dot1xCommand::Probe(options),
        } => dot1x_probe::run(options, args.format, cancelled, output),
        ActiveCommand::Vrrp {
            command: VrrpCommand::Observe(options),
        } => first_hop_probe::vrrp(options, args.format, cancelled, output)
            .map_err(Error::codes_only),
        ActiveCommand::Hsrp {
            command: HsrpCommand::Observe(options),
        } => first_hop_probe::hsrp(options, args.format, cancelled, output)
            .map_err(Error::codes_only),
        ActiveCommand::Vlan {
            command: VlanCommand::Assess(options),
        } => super::vlan_assessment::run(options, args.format, cancelled, output)
            .map_err(Error::codes_only),
        ActiveCommand::Canary {
            command: CanaryCommand::Assess(options),
        } => execute_canary(options, args.format, cancelled, output),
        ActiveCommand::Dtp {
            command: ObserveCommand::Observe(options),
        } => switching_probe::run(
            switching_probe::Kind::Dtp,
            options,
            args.format,
            cancelled,
            output,
        )
        .map_err(Error::codes_only),
        ActiveCommand::Vtp {
            command: ObserveCommand::Observe(options),
        } => switching_probe::run(
            switching_probe::Kind::Vtp,
            options,
            args.format,
            cancelled,
            output,
        )
        .map_err(Error::codes_only),
        ActiveCommand::Isl {
            command: ObserveCommand::Observe(options),
        } => isl_probe::run(options, args.format, cancelled, output).map_err(Error::codes_only),
        ActiveCommand::Mpls {
            command: MplsCommand::Observe(options),
        } => mpls_probe::run(options, args.format, cancelled, output).map_err(Error::codes_only),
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
