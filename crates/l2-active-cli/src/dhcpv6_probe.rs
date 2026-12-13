//! Prepare and execute one bounded `DHCPv6` Solicit probe

use std::{io::Write, sync::atomic::AtomicBool};

use crate::{
    ActiveOutcome, Dhcpv6ProbeArgs, Error, OutputFormat,
    runner::{Preflight, ProbeSpec, run_probe},
};

pub fn run(
    options: &Dhcpv6ProbeArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_probe(&Dhcpv6Runner(options), format, cancelled, output)
}

struct Dhcpv6Runner<'a>(&'a Dhcpv6ProbeArgs);

impl ProbeSpec for Dhcpv6Runner<'_> {
    fn preflight(&self) -> Preflight<'_> {
        Preflight::new("dhcpv6_probe", &self.0.interface)
    }

    #[cfg(target_os = "linux")]
    type Info = l2_active_linux::ndp::NdpInterfaceInfo;
    #[cfg(target_os = "linux")]
    type Plan = l2_active::dhcpv6::Dhcpv6Probe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::dhcpv6::Dhcpv6Report;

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
        let expected = (!self.0.expected_server.is_empty()).then(|| self.0.expected_server.clone());
        l2_active_linux::ndp::prepare_dhcpv6(
            info,
            self.0.source_ip,
            transaction()?,
            expected,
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
        l2_active_linux::HelperLink::open_dhcpv6(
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
        crate::dhcpv6_output::write(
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

#[cfg(target_os = "linux")]
fn transaction() -> Result<[u8; 3], Error> {
    for _ in 0..8 {
        let mut bytes = [0_u8; 3];
        getrandom::fill(&mut bytes)
            .map_err(|error| Error::Entropy(std::io::Error::other(error.to_string())))?;
        if bytes != [0, 0, 0] {
            return Ok(bytes);
        }
    }
    Err(Error::Entropy(std::io::Error::other(
        "random source returned only zero DHCPv6 transaction IDs",
    )))
}
