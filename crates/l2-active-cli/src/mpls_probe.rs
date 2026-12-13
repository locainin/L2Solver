//! Open the fixed receive-only MPLS helper

use std::{io::Write, sync::atomic::AtomicBool};

use crate::{
    ActiveOutcome, Error, MplsObserveArgs, ObserveArgs, OutputFormat,
    runner::{ObserverSpec, run_observer},
};

pub fn run(
    options: &MplsObserveArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_observer(&MplsRunner(options), format, cancelled, output)
}

struct MplsRunner<'a>(&'a MplsObserveArgs);

impl ObserverSpec for MplsRunner<'_> {
    fn operation(&self) -> &'static str {
        "mpls_observe"
    }

    fn observe(&self) -> &ObserveArgs {
        &self.0.observe
    }

    #[cfg(target_os = "linux")]
    type Plan = l2_active::mpls::MplsMonitor;
    #[cfg(target_os = "linux")]
    type Report = l2_active::mpls::MplsReport;

    #[cfg(target_os = "linux")]
    fn build(&self, prepared: &crate::observer_session::Prepared) -> Result<Self::Plan, Error> {
        // The helper verifies that the selected local MAC agrees with this monitor
        l2_active::mpls::MplsMonitor::new(
            prepared.info.mac(),
            self.0.expected_top_label,
            prepared.limits,
        )
        .map_err(|_| Error::CodesOnly {
            code: "invalid_scope",
            stage: "scope",
        })
    }

    #[cfg(target_os = "linux")]
    fn open(
        &self,
        prepared: &crate::observer_session::Prepared,
        plan: &Self::Plan,
        cancelled: &AtomicBool,
    ) -> std::io::Result<l2_active_linux::HelperLink> {
        l2_active_linux::HelperLink::open_mpls(
            &prepared.helper,
            &self.0.observe.interface,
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
        crate::mpls_output::write(context, report, format, output)
    }
}
