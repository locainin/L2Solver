//! Execute the fixed active DTP trunk-negotiation assessment

use std::{
    io::{self, Write},
    sync::atomic::AtomicBool,
    time::Duration,
};

use crate::{
    ActiveOutcome, DtpNegotiateArgs, Error, OutputFormat,
    preflight::require_acknowledgements,
    runner::{InterfaceProbe, run_interface_probe},
};

pub fn run(
    options: &DtpNegotiateArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&DtpRunner(options), format, cancelled, output)
}

struct DtpRunner<'a>(&'a DtpNegotiateArgs);

impl InterfaceProbe for DtpRunner<'_> {
    fn operation(&self) -> &'static str {
        "dtp_negotiate"
    }
    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }
    #[cfg(target_os = "linux")]
    type Plan = l2_active::switching::dtp::DtpProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::switching::dtp::DtpReport;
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
            self.0.allow_trunk_negotiation,
            self.0.dedicated_interface,
            "DTP negotiation",
        )?;
        let source = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        l2_active::switching::dtp::DtpProbe::new(
            source,
            self.0.domain.as_bytes(),
            Duration::from_millis(self.0.interval_ms),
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
        l2_active_linux::HelperLink::open_dtp_probe(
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
        crate::listen_output::switching::write_dtp_probe(&context, plan, report, format, output)
    }
}
