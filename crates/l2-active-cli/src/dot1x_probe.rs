//! Send an explicitly acknowledged EAPOL Start on a dedicated interface

use std::{
    io::{self, Write},
    sync::atomic::AtomicBool,
};

use crate::{
    ActiveOutcome, Dot1xProbeArgs, Error, OutputFormat,
    runner::{Preflight, ProbeSpec, run_probe},
};

fn require_consent(options: &Dot1xProbeArgs) -> Result<(), Error> {
    if !options.allow_eapol_start || !options.dedicated_interface {
        return Err(Error::Scope(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "EAPOL Start requires disruption consent and a dedicated interface acknowledgement",
        )));
    }
    Ok(())
}

pub fn run(
    options: &Dot1xProbeArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    require_consent(options)?;
    run_probe(&Dot1xRunner(options), format, cancelled, output)
}

#[cfg(all(test, target_os = "linux"))]
pub fn run_until(
    options: &Dot1xProbeArgs,
    limits: l2_active::Limits,
    deadline: std::time::Instant,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    require_consent(options)?;
    crate::runner::run_probe_until(
        &Dot1xRunner(options),
        limits,
        deadline,
        format,
        cancelled,
        output,
    )
}

struct Dot1xRunner<'a>(&'a Dot1xProbeArgs);

impl ProbeSpec for Dot1xRunner<'_> {
    fn preflight(&self) -> Preflight<'_> {
        Preflight::new("dot1x_probe", &self.0.interface)
    }

    #[cfg(target_os = "linux")]
    type Info = l2_active_linux::InterfaceInfo;
    #[cfg(target_os = "linux")]
    type Plan = l2_active::dot1x::Dot1xProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::dot1x::Dot1xReport;

    #[cfg(target_os = "linux")]
    fn session(&self) -> &crate::SessionArgs {
        &self.0.session
    }

    #[cfg(target_os = "linux")]
    fn discover(
        &self,
        lookup: std::time::Instant,
        cancelled: &AtomicBool,
    ) -> io::Result<Self::Info> {
        l2_active_linux::discover_until(&self.0.interface, lookup, cancelled)
    }

    #[cfg(target_os = "linux")]
    fn prepare(&self, info: &Self::Info, limits: l2_active::Limits) -> Result<Self::Plan, Error> {
        let source = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        l2_active::dot1x::Dot1xProbe::new(source, limits)
            .map_err(|error| Error::Encoding(io::Error::other(error)))
    }

    #[cfg(target_os = "linux")]
    fn open(
        &self,
        helper: &std::path::Path,
        info: &Self::Info,
        plan: &Self::Plan,
        deadline: std::time::Instant,
        cancelled: &AtomicBool,
    ) -> io::Result<l2_active_linux::HelperLink> {
        // The helper independently requires the dedication acknowledgement
        l2_active_linux::HelperLink::open_dot1x(
            helper,
            &self.0.interface,
            info,
            plan,
            self.0.dedicated_interface,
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
        close_error: Option<&io::Error>,
        format: OutputFormat,
        output: &mut impl Write,
    ) -> Result<ActiveOutcome, Error> {
        crate::dot1x_output::write(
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
