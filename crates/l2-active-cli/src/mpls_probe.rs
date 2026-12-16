//! Execute MPLS observation and bounded active MPLS label-stack probes

use std::{io, io::Write, sync::atomic::AtomicBool};

use crate::{
    ActiveOutcome, Error, MplsIcmpEchoProbeArgs, MplsObserveArgs, MplsProbeArgs,
    MplsTcpSynProbeArgs, ObserveArgs, OutputFormat,
    preflight::require_acknowledgements,
    runner::{InterfaceProbe, ObserverSpec, run_interface_probe, run_observer},
};

pub fn run(
    options: &MplsObserveArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_observer(&MplsRunner(options), format, cancelled, output)
}

pub fn run_active(
    options: &MplsProbeArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&MplsProbeRunner(options), format, cancelled, output)
}

pub fn run_tcp_syn(
    options: &MplsTcpSynProbeArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&MplsTcpSynRunner(options), format, cancelled, output)
}

pub fn run_icmp_echo(
    options: &MplsIcmpEchoProbeArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&MplsIcmpEchoRunner(options), format, cancelled, output)
}

#[cfg(target_os = "linux")]
struct MplsScope<'a> {
    destination_mac: l2_onpath::MacAddress,
    labels: &'a [u32],
    source_ip: Option<std::net::Ipv4Addr>,
    destination_ip: std::net::Ipv4Addr,
    acknowledged: bool,
    dedicated: bool,
}

#[cfg(target_os = "linux")]
fn prepare_scope(
    scope: &MplsScope<'_>,
    info: &l2_active_linux::InterfaceInfo,
) -> Result<
    (
        l2_onpath::MacAddress,
        l2_active::mpls::MplsProbeLabels,
        std::net::Ipv4Addr,
    ),
    Error,
> {
    require_acknowledgements(scope.acknowledged, scope.dedicated, "MPLS probe")?;
    if scope.destination_mac.bytes() == info.mac() {
        return Err(Error::Scope(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MPLS destination MAC must differ from the selected interface",
        )));
    }
    let source_ip =
        l2_active_linux::select_ipv4_source(info, scope.source_ip, scope.destination_ip)
            .map_err(Error::Scope)?;
    let labels = match scope.labels {
        [single] => l2_active::mpls::MplsProbeLabels::Single(*single),
        [outer, inner] => l2_active::mpls::MplsProbeLabels::Double {
            outer: *outer,
            inner: *inner,
        },
        _ => {
            return Err(Error::Scope(io::Error::new(
                io::ErrorKind::InvalidInput,
                "MPLS probe requires one or two labels",
            )));
        }
    };
    Ok((
        l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?,
        labels,
        source_ip,
    ))
}

struct MplsTcpSynRunner<'a>(&'a MplsTcpSynProbeArgs);

impl InterfaceProbe for MplsTcpSynRunner<'_> {
    fn operation(&self) -> &'static str {
        "mpls_tcp_syn_probe"
    }
    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }
    #[cfg(target_os = "linux")]
    type Plan = l2_active::mpls::MplsTcpSynProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::mpls::MplsReport;
    #[cfg(target_os = "linux")]
    fn session(&self) -> &crate::SessionArgs {
        &self.0.session
    }
    #[cfg(target_os = "linux")]
    fn prepare(
        &self,
        info: &l2_active_linux::InterfaceInfo,
        limits: l2_active::Limits,
    ) -> Result<Self::Plan, Error> {
        let (source_mac, labels, source_ip) = prepare_scope(
            &MplsScope {
                destination_mac: self.0.destination_mac,
                labels: &self.0.label,
                source_ip: self.0.source_ip,
                destination_ip: self.0.destination_ip,
                acknowledged: self.0.allow_mpls_probe,
                dedicated: self.0.dedicated_interface,
            },
            info,
        )?;
        l2_active::mpls::MplsTcpSynProbe::new(
            source_mac,
            self.0.destination_mac,
            labels,
            source_ip,
            self.0.destination_ip,
            self.0.source_port,
            self.0.destination_port,
            self.0.sequence,
            limits,
        )
        .map_err(|error| Error::Encoding(io::Error::other(error)))
    }
    #[cfg(target_os = "linux")]
    fn open(
        &self,
        helper: &std::path::Path,
        info: &l2_active_linux::InterfaceInfo,
        plan: &Self::Plan,
        deadline: std::time::Instant,
        cancelled: &AtomicBool,
    ) -> io::Result<l2_active_linux::HelperLink> {
        l2_active_linux::HelperLink::open_mpls_tcp_syn_probe(
            helper,
            &self.0.interface,
            info,
            plan,
            deadline,
            cancelled,
        )
    }
    #[cfg(target_os = "linux")]
    fn collect(
        &self,
        plan: &Self::Plan,
        link: &mut l2_active_linux::HelperLink,
        cancelled: &AtomicBool,
        deadline: std::time::Instant,
    ) -> Result<Self::Report, l2_active::RunError> {
        plan.run_until(link, cancelled, deadline)
    }
    #[cfg(target_os = "linux")]
    fn write(
        &self,
        info: &l2_active_linux::InterfaceInfo,
        plan: &Self::Plan,
        report: &Self::Report,
        close_error: Option<&io::Error>,
        format: OutputFormat,
        output: &mut impl Write,
    ) -> Result<ActiveOutcome, Error> {
        let context = crate::listen_output::collection::Context::active(
            &self.0.interface,
            info.vlan(),
            plan.limits(),
            close_error,
        );
        crate::mpls_output::write_tcp_probe(&context, plan, report, format, output)
    }
}

struct MplsIcmpEchoRunner<'a>(&'a MplsIcmpEchoProbeArgs);

impl InterfaceProbe for MplsIcmpEchoRunner<'_> {
    fn operation(&self) -> &'static str {
        "mpls_icmp_echo_probe"
    }
    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }
    #[cfg(target_os = "linux")]
    type Plan = l2_active::mpls::MplsIcmpEchoProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::mpls::MplsReport;
    #[cfg(target_os = "linux")]
    fn session(&self) -> &crate::SessionArgs {
        &self.0.session
    }
    #[cfg(target_os = "linux")]
    fn prepare(
        &self,
        info: &l2_active_linux::InterfaceInfo,
        limits: l2_active::Limits,
    ) -> Result<Self::Plan, Error> {
        let (source_mac, labels, source_ip) = prepare_scope(
            &MplsScope {
                destination_mac: self.0.destination_mac,
                labels: &self.0.label,
                source_ip: self.0.source_ip,
                destination_ip: self.0.destination_ip,
                acknowledged: self.0.allow_mpls_probe,
                dedicated: self.0.dedicated_interface,
            },
            info,
        )?;
        l2_active::mpls::MplsIcmpEchoProbe::new(
            source_mac,
            self.0.destination_mac,
            labels,
            source_ip,
            self.0.destination_ip,
            self.0.identifier,
            self.0.sequence,
            limits,
        )
        .map_err(|error| Error::Encoding(io::Error::other(error)))
    }
    #[cfg(target_os = "linux")]
    fn open(
        &self,
        helper: &std::path::Path,
        info: &l2_active_linux::InterfaceInfo,
        plan: &Self::Plan,
        deadline: std::time::Instant,
        cancelled: &AtomicBool,
    ) -> io::Result<l2_active_linux::HelperLink> {
        l2_active_linux::HelperLink::open_mpls_icmp_echo_probe(
            helper,
            &self.0.interface,
            info,
            plan,
            deadline,
            cancelled,
        )
    }
    #[cfg(target_os = "linux")]
    fn collect(
        &self,
        plan: &Self::Plan,
        link: &mut l2_active_linux::HelperLink,
        cancelled: &AtomicBool,
        deadline: std::time::Instant,
    ) -> Result<Self::Report, l2_active::RunError> {
        plan.run_until(link, cancelled, deadline)
    }
    #[cfg(target_os = "linux")]
    fn write(
        &self,
        info: &l2_active_linux::InterfaceInfo,
        plan: &Self::Plan,
        report: &Self::Report,
        close_error: Option<&io::Error>,
        format: OutputFormat,
        output: &mut impl Write,
    ) -> Result<ActiveOutcome, Error> {
        let context = crate::listen_output::collection::Context::active(
            &self.0.interface,
            info.vlan(),
            plan.limits(),
            close_error,
        );
        crate::mpls_output::write_icmp_probe(&context, plan, report, format, output)
    }
}

struct MplsProbeRunner<'a>(&'a MplsProbeArgs);

impl InterfaceProbe for MplsProbeRunner<'_> {
    fn operation(&self) -> &'static str {
        "mpls_udp_probe"
    }
    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }
    #[cfg(target_os = "linux")]
    type Plan = l2_active::mpls::MplsUdpProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::mpls::MplsReport;
    #[cfg(target_os = "linux")]
    fn session(&self) -> &crate::SessionArgs {
        &self.0.session
    }
    #[cfg(target_os = "linux")]
    fn prepare(
        &self,
        info: &l2_active_linux::InterfaceInfo,
        limits: l2_active::Limits,
    ) -> Result<Self::Plan, Error> {
        let (source_mac, labels, source_ip) = prepare_scope(
            &MplsScope {
                destination_mac: self.0.destination_mac,
                labels: &self.0.label,
                source_ip: self.0.source_ip,
                destination_ip: self.0.destination_ip,
                acknowledged: self.0.allow_mpls_probe,
                dedicated: self.0.dedicated_interface,
            },
            info,
        )?;
        let (canary, key) = crate::canary_assess::fresh_canary()?;
        l2_active::mpls::MplsUdpProbe::new(
            source_mac,
            self.0.destination_mac,
            labels,
            source_ip,
            self.0.destination_ip,
            self.0.source_port,
            self.0.destination_port,
            &canary,
            &key,
            limits,
        )
        .map_err(|error| Error::Encoding(io::Error::other(error)))
    }
    #[cfg(target_os = "linux")]
    fn open(
        &self,
        helper: &std::path::Path,
        info: &l2_active_linux::InterfaceInfo,
        plan: &Self::Plan,
        deadline: std::time::Instant,
        cancelled: &AtomicBool,
    ) -> io::Result<l2_active_linux::HelperLink> {
        l2_active_linux::HelperLink::open_mpls_udp_probe(
            helper,
            &self.0.interface,
            info,
            plan,
            deadline,
            cancelled,
        )
    }
    #[cfg(target_os = "linux")]
    fn collect(
        &self,
        plan: &Self::Plan,
        link: &mut l2_active_linux::HelperLink,
        cancelled: &AtomicBool,
        deadline: std::time::Instant,
    ) -> Result<Self::Report, l2_active::RunError> {
        plan.run_until(link, cancelled, deadline)
    }
    #[cfg(target_os = "linux")]
    fn write(
        &self,
        info: &l2_active_linux::InterfaceInfo,
        plan: &Self::Plan,
        report: &Self::Report,
        close_error: Option<&io::Error>,
        format: OutputFormat,
        output: &mut impl Write,
    ) -> Result<ActiveOutcome, Error> {
        let context = crate::listen_output::collection::Context::active(
            &self.0.interface,
            info.vlan(),
            plan.limits(),
            close_error,
        );
        crate::mpls_output::write_probe(&context, plan, report, format, output)
    }
}

struct MplsRunner<'a>(&'a MplsObserveArgs);

impl ObserverSpec for MplsRunner<'_> {
    fn operation(&self) -> &'static str {
        "mpls_observe"
    }

    fn observe(&self) -> &ObserveArgs {
        &self.0.observe
    }

    #[cfg(target_os = "linux")]
    type Plan = l2_active::mpls::MplsMonitor;
    #[cfg(target_os = "linux")]
    type Report = l2_active::mpls::MplsReport;

    #[cfg(target_os = "linux")]
    fn build(&self, prepared: &crate::observer_session::Prepared) -> Result<Self::Plan, Error> {
        // The helper verifies that the selected local MAC agrees with this monitor
        l2_active::mpls::MplsMonitor::new(
            prepared.info.mac(),
            self.0.expected_top_label,
            prepared.limits,
        )
        .map_err(|_| Error::CodesOnly {
            code: "invalid_scope",
            stage: "scope",
        })
    }

    #[cfg(target_os = "linux")]
    fn open(
        &self,
        prepared: &crate::observer_session::Prepared,
        plan: &Self::Plan,
        cancelled: &AtomicBool,
    ) -> std::io::Result<l2_active_linux::HelperLink> {
        l2_active_linux::HelperLink::open_mpls(
            &prepared.helper,
            &self.0.observe.interface,
            &prepared.info,
            plan,
            prepared.deadline,
            cancelled,
        )
    }

    #[cfg(target_os = "linux")]
    fn collect(
        &self,
        plan: &Self::Plan,
        link: &mut l2_active_linux::HelperLink,
        cancelled: &AtomicBool,
        deadline: std::time::Instant,
    ) -> Result<Self::Report, l2_active::RunError> {
        plan.run_until(link, cancelled, deadline)
    }

    #[cfg(target_os = "linux")]
    fn write(
        &self,
        context: &crate::listen_output::collection::Context<'_>,
        report: &Self::Report,
        format: OutputFormat,
        output: &mut impl Write,
    ) -> Result<ActiveOutcome, Error> {
        crate::mpls_output::write(context, report, format, output)
    }
}
