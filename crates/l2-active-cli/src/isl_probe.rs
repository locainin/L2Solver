//! Run bounded Cisco ISL observation and authenticated-canary assessment

use std::{io, io::Write, sync::atomic::AtomicBool};

use crate::{
    ActiveOutcome, Error, IslCanaryArgs, ObserveArgs, OutputFormat,
    runner::{InterfaceProbe, ObserverSpec, run_interface_probe, run_observer},
};

pub fn run(
    options: &ObserveArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_observer(&IslRunner(options), format, cancelled, output)
}

pub fn run_active(
    options: &IslCanaryArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    if !options.allow_isl_canary || !options.dedicated_interface {
        return Err(Error::Scope(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "ISL canary assessment requires disruption consent and a dedicated interface",
        )));
    }
    run_interface_probe(&IslCanaryRunner(options), format, cancelled, output)
}

struct IslRunner<'a>(&'a ObserveArgs);

impl ObserverSpec for IslRunner<'_> {
    fn operation(&self) -> &'static str {
        "isl_observe"
    }

    fn observe(&self) -> &ObserveArgs {
        self.0
    }

    #[cfg(target_os = "linux")]
    type Plan = l2_active::isl::IslMonitor;
    #[cfg(target_os = "linux")]
    type Report = l2_active::isl::IslReport;

    #[cfg(target_os = "linux")]
    fn build(&self, prepared: &crate::observer_session::Prepared) -> Result<Self::Plan, Error> {
        Ok(l2_active::isl::IslMonitor::new(prepared.limits))
    }

    #[cfg(target_os = "linux")]
    fn open(
        &self,
        prepared: &crate::observer_session::Prepared,
        plan: &Self::Plan,
        cancelled: &AtomicBool,
    ) -> std::io::Result<l2_active_linux::HelperLink> {
        l2_active_linux::HelperLink::open_isl(
            &prepared.helper,
            &self.0.interface,
            &prepared.info,
            plan,
            prepared.deadline,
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
        context: &crate::listen_output::collection::Context<'_>,
        report: &Self::Report,
        format: OutputFormat,
        output: &mut impl Write,
    ) -> Result<ActiveOutcome, Error> {
        crate::listen_output::isl::write(context, report, format, output)
    }
}

struct IslCanaryRunner<'a>(&'a IslCanaryArgs);

impl InterfaceProbe for IslCanaryRunner<'_> {
    fn operation(&self) -> &'static str {
        "isl_canary_assess"
    }

    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }

    #[cfg(target_os = "linux")]
    type Plan = l2_active::isl::IslCanaryProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::isl::IslReport;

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
        let port_index = std::num::NonZeroU16::new(self.0.port_index).ok_or_else(|| {
            Error::Scope(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ISL port index must be nonzero",
            ))
        })?;
        let (canary, key) = crate::canary_assess::fresh_canary()?;
        l2_active::isl::IslCanaryProbe::new(
            source,
            self.0.destination_mac,
            self.0.vlan,
            self.0.priority,
            port_index,
            &canary,
            &key,
            limits,
        )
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
            self.0.allow_isl_canary,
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
        crate::state_assessment_output::write_isl_canary(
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
