//! Run bounded receive-only native discovery and spanning-tree collection

use std::{io::Write, sync::atomic::AtomicBool};

use crate::{
    ActiveOutcome, Error, ListenArgs, OutputFormat,
    runner::{Preflight, ProbeSpec, run_probe},
};

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/observer_session/listen.rs"]
mod tests;

#[derive(Clone, Copy)]
pub enum Kind {
    Stp,
    Discovery,
}

impl Kind {
    const fn operation(self) -> &'static str {
        match self {
            Self::Stp => "stp_observe",
            Self::Discovery => "discovery_observe",
        }
    }
}

pub fn run(
    kind: Kind,
    options: &ListenArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_probe(&ListenRunner(kind, options), format, cancelled, output)
}

#[cfg(all(test, target_os = "linux"))]
fn run_until(
    kind: Kind,
    options: &ListenArgs,
    limits: l2_active::Limits,
    deadline: std::time::Instant,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    crate::runner::run_probe_until(
        &ListenRunner(kind, options),
        limits,
        deadline,
        format,
        cancelled,
        output,
    )
}

struct ListenRunner<'a>(Kind, &'a ListenArgs);

#[cfg(target_os = "linux")]
enum Collected {
    Stp(l2_active::stp::StpReport),
    Discovery(l2_active::discovery::DiscoveryReport),
}

impl ProbeSpec for ListenRunner<'_> {
    fn preflight(&self) -> Preflight<'_> {
        Preflight::new(self.0.operation(), &self.1.scope.interface)
    }

    #[cfg(target_os = "linux")]
    type Info = l2_active_linux::InterfaceInfo;
    #[cfg(target_os = "linux")]
    type Plan = l2_active::Limits;
    #[cfg(target_os = "linux")]
    type Report = Collected;

    #[cfg(target_os = "linux")]
    fn session(&self) -> &crate::SessionArgs {
        &self.1.scope.session
    }

    #[cfg(target_os = "linux")]
    fn discover(
        &self,
        lookup: std::time::Instant,
        cancelled: &AtomicBool,
    ) -> std::io::Result<Self::Info> {
        l2_active_linux::discover_until(&self.1.scope.interface, lookup, cancelled)
    }

    #[cfg(target_os = "linux")]
    fn prepare(&self, _info: &Self::Info, limits: l2_active::Limits) -> Result<Self::Plan, Error> {
        Ok(limits)
    }

    #[cfg(target_os = "linux")]
    fn open(
        &self,
        helper: &std::path::Path,
        info: &Self::Info,
        limits: &Self::Plan,
        deadline: std::time::Instant,
        cancelled: &AtomicBool,
    ) -> std::io::Result<l2_active_linux::HelperLink> {
        // Each helper intent joins its configured receive-only multicast groups
        match self.0 {
            Kind::Stp => l2_active_linux::HelperLink::open_stp(
                helper,
                &self.1.scope.interface,
                info,
                *limits,
                deadline,
                cancelled,
            ),
            Kind::Discovery => l2_active_linux::HelperLink::open_discovery(
                helper,
                &self.1.scope.interface,
                info,
                *limits,
                deadline,
                cancelled,
            ),
        }
    }

    #[cfg(target_os = "linux")]
    fn collect(
        &self,
        limits: &Self::Plan,
        link: &mut l2_active_linux::HelperLink,
        cancelled: &AtomicBool,
        deadline: std::time::Instant,
    ) -> Result<Self::Report, l2_active::RunError> {
        match self.0 {
            Kind::Stp => l2_active::stp::StpMonitor::new(*limits)
                .run_until(link, cancelled, deadline)
                .map(Collected::Stp),
            Kind::Discovery => l2_active::discovery::DiscoveryMonitor::new(*limits)
                .run_until(link, cancelled, deadline)
                .map(Collected::Discovery),
        }
    }

    #[cfg(target_os = "linux")]
    fn write(
        &self,
        info: &Self::Info,
        limits: &Self::Plan,
        report: &Self::Report,
        close_error: Option<&std::io::Error>,
        format: OutputFormat,
        output: &mut impl Write,
    ) -> Result<ActiveOutcome, Error> {
        match report {
            Collected::Stp(report) => crate::listen_output::write_stp(
                &self.1.scope.interface,
                info.vlan(),
                *limits,
                report,
                close_error,
                format,
                output,
            ),
            Collected::Discovery(report) => crate::listen_output::write_discovery(
                &self.1.scope.interface,
                info.vlan(),
                *limits,
                report,
                close_error,
                format,
                output,
            ),
        }
    }
}
