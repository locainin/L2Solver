//! Prepare a scoped ARP probe and use only the separately privileged helper

use std::{io::Write, sync::atomic::AtomicBool};

use crate::{
    ActiveOutcome, ArpProbeArgs, Error, OutputFormat,
    runner::{Preflight, ProbeSpec, run_probe},
};

pub fn run(
    options: &ArpProbeArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_probe(&ArpRunner(options), format, cancelled, output)
}

#[cfg(all(test, target_os = "linux"))]
pub fn run_until(
    options: &ArpProbeArgs,
    limits: l2_active::Limits,
    deadline: std::time::Instant,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    crate::runner::run_probe_until(
        &ArpRunner(options),
        limits,
        deadline,
        format,
        cancelled,
        output,
    )
}

struct ArpRunner<'a>(&'a ArpProbeArgs);

impl ProbeSpec for ArpRunner<'_> {
    fn preflight(&self) -> Preflight<'_> {
        Preflight::new("arp_probe", &self.0.interface).with_target(self.0.target.into())
    }

    #[cfg(target_os = "linux")]
    type Info = l2_active_linux::InterfaceInfo;
    #[cfg(target_os = "linux")]
    type Plan = l2_active::ArpProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::ArpReport;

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
        l2_active_linux::discover_until(&self.0.interface, lookup, cancelled)
    }

    #[cfg(target_os = "linux")]
    fn prepare(&self, info: &Self::Info, limits: l2_active::Limits) -> Result<Self::Plan, Error> {
        let source = l2_active_linux::select_arp_source(info, self.0.source_ip, self.0.target)
            .map_err(Error::Scope)?;
        let mac = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        l2_active::ArpProbe::new(mac, source, self.0.target, self.0.expected_mac, limits)
            .map_err(Error::Plan)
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
        // The worker rechecks this exact interface identity and plan before opening a socket
        l2_active_linux::HelperLink::open(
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
        crate::arp_output::write(
            &self.0.interface,
            info.vlan(),
            plan,
            report,
            close_error,
            format,
            output,
        )
    }
}
