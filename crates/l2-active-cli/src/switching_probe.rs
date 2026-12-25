//! Run bounded receive-only DTP and VTP observations

use std::{io::Write, sync::atomic::AtomicBool};

use crate::{
    ActiveOutcome, Error, ObserveArgs, OutputFormat,
    runner::{ObserverSpec, run_observer},
};

/// Select one Cisco switching protocol for observation
#[derive(Clone, Copy)]
pub enum Kind {
    Dtp,
    Vtp,
}

impl Kind {
    const fn operation(self) -> &'static str {
        match self {
            Self::Dtp => "dtp_observe",
            Self::Vtp => "vtp_observe",
        }
    }
}

pub fn run(
    kind: Kind,
    options: &ObserveArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_observer(&SwitchingRunner(kind, options), format, cancelled, output)
}

struct SwitchingRunner<'a>(Kind, &'a ObserveArgs);

#[cfg(target_os = "linux")]
enum Plan {
    Dtp(l2_active::switching::dtp::DtpMonitor),
    Vtp(l2_active::switching::vtp::VtpMonitor),
}

#[cfg(target_os = "linux")]
enum Collected {
    Dtp(l2_active::switching::dtp::DtpReport),
    Vtp(l2_active::switching::vtp::VtpReport),
}

impl ObserverSpec for SwitchingRunner<'_> {
    fn operation(&self) -> &'static str {
        self.0.operation()
    }

    fn observe(&self) -> &ObserveArgs {
        self.1
    }

    #[cfg(target_os = "linux")]
    type Plan = Plan;
    #[cfg(target_os = "linux")]
    type Report = Collected;

    #[cfg(target_os = "linux")]
    fn build(&self, prepared: &crate::observer_session::Prepared) -> Result<Self::Plan, Error> {
        Ok(match self.0 {
            Kind::Dtp => Plan::Dtp(l2_active::switching::dtp::DtpMonitor::new(prepared.limits)),
            Kind::Vtp => Plan::Vtp(l2_active::switching::vtp::VtpMonitor::new(prepared.limits)),
        })
    }

    #[cfg(target_os = "linux")]
    fn open(
        &self,
        prepared: &crate::observer_session::Prepared,
        plan: &Self::Plan,
        cancelled: &AtomicBool,
    ) -> std::io::Result<l2_active_linux::HelperLink> {
        match plan {
            Plan::Dtp(monitor) => l2_active_linux::HelperLink::open_dtp(
                &prepared.helper,
                &self.1.scope.interface,
                &prepared.info,
                monitor,
                prepared.deadline,
                cancelled,
            ),
            Plan::Vtp(monitor) => l2_active_linux::HelperLink::open_vtp(
                &prepared.helper,
                &self.1.scope.interface,
                &prepared.info,
                monitor,
                prepared.deadline,
                cancelled,
            ),
        }
    }

    #[cfg(target_os = "linux")]
    fn collect(
        &self,
        plan: &Self::Plan,
        link: &mut l2_active_linux::HelperLink,
        cancelled: &AtomicBool,
        deadline: std::time::Instant,
    ) -> Result<Self::Report, l2_active::RunError> {
        match plan {
            Plan::Dtp(monitor) => monitor
                .run_until(link, cancelled, deadline)
                .map(Collected::Dtp),
            Plan::Vtp(monitor) => monitor
                .run_until(link, cancelled, deadline)
                .map(Collected::Vtp),
        }
    }

    #[cfg(target_os = "linux")]
    fn write(
        &self,
        context: &crate::listen_output::collection::Context<'_>,
        report: &Self::Report,
        format: OutputFormat,
        output: &mut impl Write,
    ) -> Result<ActiveOutcome, Error> {
        match report {
            Collected::Dtp(report) => {
                crate::listen_output::switching::write_dtp(context, report, format, output)
            }
            Collected::Vtp(report) => {
                crate::listen_output::switching::write_vtp(context, report, format, output)
            }
        }
    }
}

#[cfg(test)]
#[path = "../tests/switching/probe.rs"]
mod tests;
