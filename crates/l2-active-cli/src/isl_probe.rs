//! Run bounded receive-only ISL observations

use std::{io::Write, sync::atomic::AtomicBool};

use crate::{
    ActiveOutcome, Error, ObserveArgs, OutputFormat,
    runner::{ObserverSpec, run_observer},
};

pub fn run(
    options: &ObserveArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_observer(&IslRunner(options), format, cancelled, output)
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
