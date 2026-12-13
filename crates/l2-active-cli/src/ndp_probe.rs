//! Prepare one IPv6 neighbor probe with a pinned native interface

use std::{io::Write, sync::atomic::AtomicBool};

use crate::{
    ActiveOutcome, Error, NdpProbeArgs, OutputFormat,
    runner::{Preflight, ProbeSpec, run_probe},
};

pub fn run(
    options: &NdpProbeArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_probe(&NdpRunner(options), format, cancelled, output)
}

#[cfg(all(test, target_os = "linux"))]
pub fn run_until(
    options: &NdpProbeArgs,
    limits: l2_active::Limits,
    deadline: std::time::Instant,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    crate::runner::run_probe_until(
        &NdpRunner(options),
        limits,
        deadline,
        format,
        cancelled,
        output,
    )
}

struct NdpRunner<'a>(&'a NdpProbeArgs);

impl ProbeSpec for NdpRunner<'_> {
    fn preflight(&self) -> Preflight<'_> {
        Preflight::new("ndp_probe", &self.0.interface).with_target(self.0.target.into())
    }

    #[cfg(target_os = "linux")]
    type Info = l2_active_linux::ndp::NdpInterfaceInfo;
    #[cfg(target_os = "linux")]
    type Plan = l2_active::NdpProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::NdpReport;

    #[cfg(target_os = "linux")]
    fn session(&self) -> &crate::SessionArgs {
        &self.0.session
    }

    #[cfg(target_os = "linux")]
    fn discover(
        &self,
        lookup: std::time::Instant,
        cancelled: &AtomicBool,
    ) -> std::io::Result<Self::Info> {
        l2_active_linux::ndp::discover_until(&self.0.interface, lookup, cancelled)
    }

    #[cfg(target_os = "linux")]
    fn prepare(&self, info: &Self::Info, limits: l2_active::Limits) -> Result<Self::Plan, Error> {
        l2_active_linux::ndp::prepare(
            info,
            self.0.source_ip,
            self.0.target,
            self.0.expected_mac,
            limits,
        )
        .map_err(Error::Scope)
    }

    #[cfg(target_os = "linux")]
    fn open(
        &self,
        helper: &std::path::Path,
        info: &Self::Info,
        plan: &Self::Plan,
        deadline: std::time::Instant,
        cancelled: &AtomicBool,
    ) -> std::io::Result<l2_active_linux::HelperLink> {
        // The helper repeats source assignment and scope validation before sending
        l2_active_linux::HelperLink::open_ndp(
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
        info: &Self::Info,
        plan: &Self::Plan,
        report: &Self::Report,
        close_error: Option<&std::io::Error>,
        format: OutputFormat,
        output: &mut impl Write,
    ) -> Result<ActiveOutcome, Error> {
        crate::ndp_output::write(
            self.0,
            info.interface().vlan(),
            plan,
            report,
            close_error,
            format,
            output,
        )
    }
}
