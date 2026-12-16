//! Prepare one DHCP discovery using the selected interface's own identity

use std::{io::Write, sync::atomic::AtomicBool};

use crate::{
    ActiveOutcome, DhcpProbeArgs, Error, OutputFormat,
    runner::{Preflight, ProbeSpec, run_probe},
};

pub fn run(
    options: &DhcpProbeArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_probe(&DhcpRunner(options), format, cancelled, output)
}

#[cfg(all(test, target_os = "linux"))]
pub fn run_until(
    options: &DhcpProbeArgs,
    limits: l2_active::Limits,
    deadline: std::time::Instant,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    crate::runner::run_probe_until(
        &DhcpRunner(options),
        limits,
        deadline,
        format,
        cancelled,
        output,
    )
}

struct DhcpRunner<'a>(&'a DhcpProbeArgs);

impl ProbeSpec for DhcpRunner<'_> {
    fn preflight(&self) -> Preflight<'_> {
        Preflight::new("dhcp_probe", &self.0.interface)
    }

    #[cfg(target_os = "linux")]
    type Info = l2_active_linux::InterfaceInfo;
    #[cfg(target_os = "linux")]
    type Plan = l2_active::dhcp::DhcpProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::dhcp::DhcpReport;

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
        let source = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let allowed =
            (!self.0.expected_server.is_empty()).then_some(self.0.expected_server.as_slice());
        l2_active::dhcp::DhcpProbe::new(source, transaction()?, allowed, limits)
            .map_err(Error::DhcpPlan)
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
        l2_active_linux::HelperLink::open_dhcp(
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
        crate::dhcp_output::write(
            self.0,
            info.vlan(),
            plan,
            report,
            close_error,
            format,
            output,
        )
    }
}

#[cfg(target_os = "linux")]
pub fn transaction() -> Result<std::num::NonZeroU32, Error> {
    for _ in 0..8 {
        let mut bytes = [0_u8; 4];
        getrandom::fill(&mut bytes)
            .map_err(|error| Error::Entropy(std::io::Error::other(error.to_string())))?;
        if let Some(value) = std::num::NonZeroU32::new(u32::from_ne_bytes(bytes)) {
            return Ok(value);
        }
    }
    Err(Error::Entropy(std::io::Error::other(
        "random source returned only zero transaction IDs",
    )))
}
