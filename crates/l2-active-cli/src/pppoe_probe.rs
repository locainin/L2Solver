//! Execute one bounded `PPPoE` discovery exchange through the typed helper

use std::{io::Write, sync::atomic::AtomicBool};

use crate::{
    ActiveOutcome, Error, OutputFormat, PppoeDiscoverArgs,
    runner::{InterfaceProbe, run_interface_probe},
};

pub fn run(
    options: &PppoeDiscoverArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&PppoeRunner(options), format, cancelled, output)
}

struct PppoeRunner<'a>(&'a PppoeDiscoverArgs);

impl InterfaceProbe for PppoeRunner<'_> {
    fn operation(&self) -> &'static str {
        "pppoe_discover"
    }

    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }

    #[cfg(target_os = "linux")]
    type Plan = l2_active::pppoe::PppoeDiscoveryProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::pppoe::PppoeDiscoveryReport;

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
        let mut host_unique = [0_u8; 16];
        getrandom::fill(&mut host_unique)
            .map_err(|error| Error::Entropy(std::io::Error::other(error.to_string())))?;
        let source = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let expected = (!self.0.expected_access_concentrator.is_empty())
            .then(|| self.0.expected_access_concentrator.clone());
        l2_active::pppoe::PppoeDiscoveryProbe::new(
            source,
            self.0
                .service_name
                .as_deref()
                .unwrap_or_default()
                .as_bytes(),
            host_unique,
            expected,
            limits,
        )
        .map_err(|error| Error::Encoding(std::io::Error::other(error)))
    }

    #[cfg(target_os = "linux")]
    fn open(
        &self,
        helper: &std::path::Path,
        info: &l2_active_linux::InterfaceInfo,
        plan: &Self::Plan,
        deadline: std::time::Instant,
        cancelled: &AtomicBool,
    ) -> std::io::Result<l2_active_linux::HelperLink> {
        l2_active_linux::HelperLink::open_extended(
            helper,
            &self.0.interface,
            info,
            plan,
            None,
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
        close_error: Option<&std::io::Error>,
        format: OutputFormat,
        output: &mut impl Write,
    ) -> Result<ActiveOutcome, Error> {
        crate::pppoe_output::write(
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
