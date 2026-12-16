//! Execute bounded active spanning-tree guard and TCN assessments

use std::{
    io::{self, Write},
    sync::atomic::AtomicBool,
};

use crate::{
    ActiveOutcome, Error, OutputFormat, StpGuardArgs, StpTcnArgs,
    preflight::require_acknowledgements,
    runner::{InterfaceProbe, run_interface_probe},
};

pub fn run(
    options: &StpGuardArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&StpRunner(options), format, cancelled, output)
}

pub fn run_tcn(
    options: &StpTcnArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&StpTcnRunner(options), format, cancelled, output)
}

struct StpTcnRunner<'a>(&'a StpTcnArgs);

impl InterfaceProbe for StpTcnRunner<'_> {
    fn operation(&self) -> &'static str {
        "stp_tcn_assess"
    }
    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }
    #[cfg(target_os = "linux")]
    type Plan = l2_active::stp::StpTcnProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::stp::StpReport;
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
        require_acknowledgements(
            self.0.allow_topology_change,
            self.0.dedicated_interface,
            "STP TCN assessment",
        )?;
        let source = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        l2_active::stp::StpTcnProbe::new(source, limits)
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
        l2_active_linux::HelperLink::open_stp_tcn_probe(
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
        crate::listen_output::write_stp_tcn_probe(
            &self.0.interface,
            info.vlan(),
            plan.limits(),
            report,
            close_error,
            format,
            output,
        )
    }
}

struct StpRunner<'a>(&'a StpGuardArgs);

impl InterfaceProbe for StpRunner<'_> {
    fn operation(&self) -> &'static str {
        "stp_guard_assess"
    }
    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }
    #[cfg(target_os = "linux")]
    type Plan = l2_active::stp::StpGuardProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::stp::StpReport;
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
        require_acknowledgements(
            self.0.allow_superior_bpdu,
            self.0.dedicated_interface,
            "STP guard assessment",
        )?;
        let source = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        l2_active::stp::StpGuardProbe::new(source, limits)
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
        l2_active_linux::HelperLink::open_stp_guard_probe(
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
        crate::listen_output::write_stp_probe(
            &context,
            plan.source_mac().bytes(),
            report,
            format,
            output,
        )
    }
}
