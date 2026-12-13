//! Prepare and execute one bounded IPv6 Router Solicitation probe

use std::{io::Write, sync::atomic::AtomicBool};

use crate::{
    ActiveOutcome, Error, OutputFormat, RouterProbeArgs,
    runner::{Preflight, ProbeSpec, run_probe},
};

pub fn run(
    options: &RouterProbeArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_probe(&RouterRunner(options), format, cancelled, output)
}

struct RouterRunner<'a>(&'a RouterProbeArgs);

impl ProbeSpec for RouterRunner<'_> {
    fn preflight(&self) -> Preflight<'_> {
        Preflight::new("ndp_router_probe", &self.0.interface)
    }

    #[cfg(target_os = "linux")]
    type Info = l2_active_linux::ndp::NdpInterfaceInfo;
    #[cfg(target_os = "linux")]
    type Plan = l2_active::router::RouterProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::router::RouterReport;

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
        let expected = (!self.0.expected_router.is_empty()).then(|| self.0.expected_router.clone());
        l2_active_linux::ndp::prepare_router(info, self.0.source_ip, expected, limits)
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
        l2_active_linux::HelperLink::open_router(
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
        crate::router_output::write(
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
