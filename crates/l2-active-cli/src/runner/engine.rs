//! Shared preflight, helper-lifecycle, and platform-gate runners for active operations

use std::{
    io::Write,
    net::IpAddr,
    sync::atomic::{AtomicBool, Ordering},
};

use l2_active_linux::InterfaceSelector;

use crate::{
    ActiveOutcome, Error, ObserveArgs, OutputFormat,
    preflight::{self, HelperStage, PreflightStop},
};

#[cfg(target_os = "linux")]
use std::{io, path::Path, time::Instant};

#[cfg(target_os = "linux")]
use l2_active::{Limits, RunError};
#[cfg(target_os = "linux")]
use l2_active_linux::HelperLink;

#[cfg(target_os = "linux")]
use crate::{
    SessionArgs, listen_output::collection::Context, observer_session::Prepared, session_options,
};

pub struct Preflight<'a> {
    operation: &'static str,
    interface: &'a InterfaceSelector,
    target: Option<IpAddr>,
}

impl<'a> Preflight<'a> {
    pub const fn new(operation: &'static str, interface: &'a InterfaceSelector) -> Self {
        Self {
            operation,
            interface,
            target: None,
        }
    }

    pub const fn with_target(mut self, target: IpAddr) -> Self {
        self.target = Some(target);
        self
    }

    fn stopped(
        &self,
        format: OutputFormat,
        output: &mut impl Write,
        reason: PreflightStop,
        stage: HelperStage,
    ) -> Result<ActiveOutcome, Error> {
        preflight::write_stopped(
            self.operation,
            self.interface,
            self.target,
            format,
            output,
            reason,
            stage,
        )
    }
}

pub trait ProbeSpec {
    fn preflight(&self) -> Preflight<'_>;

    #[cfg(target_os = "linux")]
    type Info;
    #[cfg(target_os = "linux")]
    type Plan;
    #[cfg(target_os = "linux")]
    type Report;

    #[cfg(target_os = "linux")]
    fn session(&self) -> &SessionArgs;

    #[cfg(target_os = "linux")]
    fn discover(&self, lookup: Instant, cancelled: &AtomicBool) -> io::Result<Self::Info>;

    #[cfg(target_os = "linux")]
    fn prepare(&self, info: &Self::Info, limits: Limits) -> Result<Self::Plan, Error>;

    #[cfg(target_os = "linux")]
    fn open(
        &self,
        helper: &Path,
        info: &Self::Info,
        plan: &Self::Plan,
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> io::Result<HelperLink>;

    #[cfg(target_os = "linux")]
    fn collect(
        &self,
        plan: &Self::Plan,
        link: &mut HelperLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<Self::Report, RunError>;

    #[cfg(target_os = "linux")]
    fn write(
        &self,
        info: &Self::Info,
        plan: &Self::Plan,
        report: &Self::Report,
        close_error: Option<&io::Error>,
        format: OutputFormat,
        output: &mut impl Write,
    ) -> Result<ActiveOutcome, Error>;
}

pub trait ObserverSpec {
    fn operation(&self) -> &'static str;
    fn observe(&self) -> &ObserveArgs;

    #[cfg(target_os = "linux")]
    type Plan;
    #[cfg(target_os = "linux")]
    type Report;

    #[cfg(target_os = "linux")]
    fn build(&self, prepared: &Prepared) -> Result<Self::Plan, Error>;

    #[cfg(target_os = "linux")]
    fn open(
        &self,
        prepared: &Prepared,
        plan: &Self::Plan,
        cancelled: &AtomicBool,
    ) -> io::Result<HelperLink>;

    #[cfg(target_os = "linux")]
    fn collect(
        &self,
        plan: &Self::Plan,
        link: &mut HelperLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<Self::Report, RunError>;

    #[cfg(target_os = "linux")]
    fn write(
        &self,
        context: &Context<'_>,
        report: &Self::Report,
        format: OutputFormat,
        output: &mut impl Write,
    ) -> Result<ActiveOutcome, Error>;
}

pub trait InterfaceProbe {
    fn operation(&self) -> &'static str;
    fn interface(&self) -> &InterfaceSelector;

    #[cfg(target_os = "linux")]
    type Plan;
    #[cfg(target_os = "linux")]
    type Report;

    #[cfg(target_os = "linux")]
    fn session(&self) -> &SessionArgs;

    #[cfg(target_os = "linux")]
    fn prepare(
        &self,
        info: &l2_active_linux::InterfaceInfo,
        limits: Limits,
    ) -> Result<Self::Plan, Error>;

    #[cfg(target_os = "linux")]
    fn open(
        &self,
        helper: &Path,
        info: &l2_active_linux::InterfaceInfo,
        plan: &Self::Plan,
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> io::Result<HelperLink>;

    #[cfg(target_os = "linux")]
    fn collect(
        &self,
        plan: &Self::Plan,
        link: &mut HelperLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<Self::Report, RunError>;

    #[cfg(target_os = "linux")]
    fn write(
        &self,
        info: &l2_active_linux::InterfaceInfo,
        plan: &Self::Plan,
        report: &Self::Report,
        close_error: Option<&io::Error>,
        format: OutputFormat,
        output: &mut impl Write,
    ) -> Result<ActiveOutcome, Error>;
}

struct InterfaceRunner<'a, P>(&'a P);

impl<P: InterfaceProbe> ProbeSpec for InterfaceRunner<'_, P> {
    fn preflight(&self) -> Preflight<'_> {
        Preflight::new(self.0.operation(), self.0.interface())
    }

    #[cfg(target_os = "linux")]
    type Info = l2_active_linux::InterfaceInfo;
    #[cfg(target_os = "linux")]
    type Plan = P::Plan;
    #[cfg(target_os = "linux")]
    type Report = P::Report;

    #[cfg(target_os = "linux")]
    fn session(&self) -> &SessionArgs {
        self.0.session()
    }

    #[cfg(target_os = "linux")]
    fn discover(&self, lookup: Instant, cancelled: &AtomicBool) -> io::Result<Self::Info> {
        l2_active_linux::discover_until(self.0.interface(), lookup, cancelled)
    }

    #[cfg(target_os = "linux")]
    fn prepare(&self, info: &Self::Info, limits: Limits) -> Result<Self::Plan, Error> {
        self.0.prepare(info, limits)
    }

    #[cfg(target_os = "linux")]
    fn open(
        &self,
        helper: &Path,
        info: &Self::Info,
        plan: &Self::Plan,
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> io::Result<HelperLink> {
        self.0.open(helper, info, plan, deadline, cancelled)
    }

    #[cfg(target_os = "linux")]
    fn collect(
        &self,
        plan: &Self::Plan,
        link: &mut HelperLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<Self::Report, RunError> {
        self.0.collect(plan, link, cancelled, deadline)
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
        self.0
            .write(info, plan, report, close_error, format, output)
    }
}

pub fn run_interface_probe(
    spec: &impl InterfaceProbe,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_probe(&InterfaceRunner(spec), format, cancelled, output)
}

pub fn run_probe(
    spec: &impl ProbeSpec,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    if cancelled.load(Ordering::Acquire) {
        return spec.preflight().stopped(
            format,
            output,
            PreflightStop::Cancelled,
            HelperStage::NotStarted,
        );
    }
    #[cfg(target_os = "linux")]
    {
        let (limits, deadline) = session_options::start(spec.session())?;
        run_probe_until(spec, limits, deadline, format, cancelled, output)
    }
    #[cfg(not(target_os = "linux"))]
    Err(unsupported())
}

#[cfg(target_os = "linux")]
pub fn run_probe_until(
    spec: &impl ProbeSpec,
    limits: Limits,
    deadline: Instant,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let preflight = spec.preflight();
    let lookup = preflight::lookup_deadline(deadline)?;
    let info = match spec.discover(lookup, cancelled) {
        Ok(info) => info,
        Err(error) => {
            return preflight.stopped(
                format,
                output,
                preflight::discovery_failure(error, cancelled)?,
                HelperStage::NotStarted,
            );
        }
    };
    let plan = spec.prepare(&info, limits)?;
    if cancelled.load(Ordering::Acquire) {
        return preflight.stopped(
            format,
            output,
            PreflightStop::Cancelled,
            HelperStage::NotStarted,
        );
    }
    let helper = session_options::helper(spec.session().helper.as_deref())?;
    let opened = spec.open(&helper, &info, &plan, deadline, cancelled);
    let (report, close_error) = match open_and_collect(
        &preflight,
        format,
        cancelled,
        output,
        opened,
        |link, admitted| spec.collect(&plan, link, cancelled, admitted),
    )? {
        SessionResult::Stopped(outcome) => return Ok(outcome),
        SessionResult::Finished(report, close_error) => (report, close_error),
    };
    spec.write(&info, &plan, &report, close_error.as_ref(), format, output)
}

pub fn run_observer(
    spec: &impl ObserverSpec,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let options = spec.observe();
    let preflight = Preflight::new(spec.operation(), &options.scope.interface);
    if cancelled.load(Ordering::Acquire) {
        return preflight.stopped(
            format,
            output,
            PreflightStop::Cancelled,
            HelperStage::NotStarted,
        );
    }
    #[cfg(target_os = "linux")]
    {
        let prepared = match crate::observer_session::prepare(options, cancelled) {
            Ok(prepared) => prepared,
            Err(Error::Discovery(error)) => {
                return preflight.stopped(
                    format,
                    output,
                    preflight::discovery_failure(error, cancelled)?,
                    HelperStage::NotStarted,
                );
            }
            Err(error) => return Err(error),
        };
        let plan = spec.build(&prepared)?;
        let opened = spec.open(&prepared, &plan, cancelled);
        let (report, close_error) = match open_and_collect(
            &preflight,
            format,
            cancelled,
            output,
            opened,
            |link, admitted| spec.collect(&plan, link, cancelled, admitted),
        )? {
            SessionResult::Stopped(outcome) => return Ok(outcome),
            SessionResult::Finished(report, close_error) => (report, close_error),
        };
        let context = Context::new(
            options,
            prepared.info.vlan(),
            prepared.limits,
            close_error.as_ref(),
        );
        spec.write(&context, &report, format, output)
    }
    #[cfg(not(target_os = "linux"))]
    Err(unsupported())
}

#[cfg(target_os = "linux")]
enum SessionResult<R> {
    Stopped(ActiveOutcome),
    Finished(R, Option<io::Error>),
}

#[cfg(target_os = "linux")]
fn open_and_collect<R>(
    preflight: &Preflight<'_>,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
    opened: io::Result<HelperLink>,
    collect: impl FnOnce(&mut HelperLink, Instant) -> Result<R, RunError>,
) -> Result<SessionResult<R>, Error> {
    let mut link = match opened {
        Ok(link) => link,
        Err(error) => {
            return preflight
                .stopped(
                    format,
                    output,
                    preflight::open_failure(error, cancelled)?,
                    HelperStage::Opening,
                )
                .map(SessionResult::Stopped);
        }
    };
    let admitted_deadline = link.deadline();
    let result = collect(&mut link, admitted_deadline);
    let (report, close_error) = session_options::finish(result, link.close())?;
    Ok(SessionResult::Finished(report, close_error))
}

#[cfg(not(target_os = "linux"))]
fn unsupported() -> Error {
    Error::Helper(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "active packet I/O requires Linux",
    ))
}
