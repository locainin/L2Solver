//! Trigger and collect bounded, unauthenticated MKA posture through the typed helper

use std::{io, io::Write, sync::atomic::AtomicBool};

use crate::{
    ActiveOutcome, Dot1xProbeArgs, Error, OutputFormat,
    runner::{InterfaceProbe, run_interface_probe},
};

pub fn run(
    options: &Dot1xProbeArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    if !options.allow_eapol_start || !options.dedicated_interface {
        return Err(Error::Scope(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "MKA posture trigger requires disruption consent and a dedicated interface",
        )));
    }
    run_interface_probe(&MkaRunner(options), format, cancelled, output)
}

struct MkaRunner<'a>(&'a Dot1xProbeArgs);

impl InterfaceProbe for MkaRunner<'_> {
    fn operation(&self) -> &'static str {
        "mka_posture"
    }

    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }

    #[cfg(target_os = "linux")]
    type Plan = l2_active::mka::MkaPostureProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::mka::MkaReport;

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
        let source = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        l2_active::mka::MkaPostureProbe::new(source, limits)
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
        let acknowledgement = l2_active_linux::ActiveAssessmentAcknowledgement::new(
            self.0.allow_eapol_start,
            self.0.dedicated_interface,
        )?;
        l2_active_linux::HelperLink::open_extended(
            helper,
            &self.0.interface,
            info,
            plan,
            Some(acknowledgement),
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
        crate::mka_output::write(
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
