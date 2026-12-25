//! Open native receive-only helpers for bounded first-hop observation

use std::{io::Write, num::NonZeroU8, sync::atomic::AtomicBool};

use crate::{
    ActiveOutcome, Error, HsrpObserveArgs, ObserveArgs, OutputFormat, VrrpObserveArgs,
    runner::{ObserverSpec, run_observer},
};

#[derive(Clone, Copy)]
enum Kind {
    Vrrp(Option<NonZeroU8>),
    Hsrp(Option<u8>),
}

impl Kind {
    const fn operation(self) -> &'static str {
        match self {
            Self::Vrrp(_) => "vrrp_observe",
            Self::Hsrp(_) => "hsrp_observe",
        }
    }
}

pub fn vrrp(
    options: &VrrpObserveArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_observer(
        &FirstHopRunner(Kind::Vrrp(options.vrid), &options.observe),
        format,
        cancelled,
        output,
    )
}

pub fn hsrp(
    options: &HsrpObserveArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_observer(
        &FirstHopRunner(Kind::Hsrp(options.group), &options.observe),
        format,
        cancelled,
        output,
    )
}

struct FirstHopRunner<'a>(Kind, &'a ObserveArgs);

#[cfg(target_os = "linux")]
enum Plan {
    Vrrp(l2_active::first_hop::vrrp::VrrpMonitor),
    Hsrp(l2_active::first_hop::hsrp::HsrpMonitor),
}

#[cfg(target_os = "linux")]
enum Collected {
    Vrrp(Option<NonZeroU8>, l2_active::first_hop::vrrp::VrrpReport),
    Hsrp(Option<u8>, l2_active::first_hop::hsrp::HsrpReport),
}

impl ObserverSpec for FirstHopRunner<'_> {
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
            Kind::Vrrp(vrid) => Plan::Vrrp(l2_active::first_hop::vrrp::VrrpMonitor::new(
                vrid,
                prepared.limits,
            )),
            Kind::Hsrp(group) => Plan::Hsrp(l2_active::first_hop::hsrp::HsrpMonitor::new(
                group,
                prepared.limits,
            )),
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
            Plan::Vrrp(monitor) => l2_active_linux::HelperLink::open_vrrp(
                &prepared.helper,
                &self.1.scope.interface,
                &prepared.info,
                monitor,
                prepared.deadline,
                cancelled,
            ),
            Plan::Hsrp(monitor) => l2_active_linux::HelperLink::open_hsrp(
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
            Plan::Vrrp(monitor) => monitor
                .run_until(link, cancelled, deadline)
                .map(|report| Collected::Vrrp(monitor.vrid(), report)),
            Plan::Hsrp(monitor) => monitor
                .run_until(link, cancelled, deadline)
                .map(|report| Collected::Hsrp(monitor.group(), report)),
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
            Collected::Vrrp(vrid, report) => {
                crate::first_hop_output::write_vrrp(context, *vrid, report, format, output)
            }
            Collected::Hsrp(group, report) => {
                crate::first_hop_output::write_hsrp(context, *group, report, format, output)
            }
        }
    }
}
