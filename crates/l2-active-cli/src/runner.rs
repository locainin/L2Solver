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

macro_rules! define_interface_probe {
    (@scope $self:ident) => {
        &$self.0.scope
    };
    (@scope $self:ident, |$opts:ident| $expr:expr) => {{
        let $opts = $self.0;
        $expr
    }};
    (@precheck $options:ident) => {};
    (@precheck $options:ident, |$opts:ident| $body:expr) => {{
        let $opts = $options;
        $body?;
    }};
    (@open $self:ident, $helper:ident, $info:ident, $plan:ident, $deadline:ident, $cancelled:ident,
        open_consented: |$oc_opts:ident| $oc_consent:expr
    ) => {{
        let $oc_opts = $self.0;
        crate::session_options::open_consented(
            $helper,
            <Self as crate::runner::InterfaceProbe>::interface($self),
            $info,
            $plan,
            $oc_consent,
            $deadline,
            $cancelled,
        )
    }};
    (@open $self:ident, $helper:ident, $info:ident, $plan:ident, $deadline:ident, $cancelled:ident,
        open: |$o_opts:ident, $o_helper:ident, $o_info:ident, $o_plan:ident, $o_deadline:ident, $o_cancelled:ident| $o_body:expr
    ) => {{
        let $o_opts = $self.0;
        let $o_helper = $helper;
        let $o_info = $info;
        let $o_plan = $plan;
        let $o_deadline = $deadline;
        let $o_cancelled = $cancelled;
        $o_body
    }};
    (@collect $plan:ident, $link:ident, $cancelled:ident, $deadline:ident) => {
        $plan.run_until($link, $cancelled, $deadline)
    };
    (@collect $plan:ident, $link:ident, $cancelled:ident, $deadline:ident,
        |$c_plan:ident, $c_link:ident, $c_cancelled:ident, $c_deadline:ident| $c_body:expr
    ) => {{
        let $c_plan = $plan;
        let $c_link = $link;
        let $c_cancelled = $cancelled;
        let $c_deadline = $deadline;
        $c_body
    }};
    (
        run: $run:ident,
        runner: $runner:ident,
        args: $args:ty,
        operation: $operation:expr,
        $(scope: |$scope_opts:ident| $scope_expr:expr,)?
        $(precheck: |$pre_opts:ident| $pre_body:expr,)?
        plan: $plan:ty,
        report: $report:ty,
        prepare: |$prep_opts:ident, $prep_info:ident, $prep_limits:ident| $prep_body:expr,
        $open_kind:ident: |$($open_args:ident),+| $open_expr:expr,
        $(collect: |$c_plan:ident, $c_link:ident, $c_cancelled:ident, $c_deadline:ident| $c_body:expr,)?
        write: |$w_opts:ident, $w_info:ident, $w_plan:ident, $w_report:ident, $w_close:ident, $w_format:ident, $w_out:ident| $w_body:expr $(,)?
    ) => {
        pub fn $run(
            options: &$args,
            format: crate::OutputFormat,
            cancelled: &std::sync::atomic::AtomicBool,
            output: &mut impl std::io::Write,
        ) -> Result<crate::ActiveOutcome, crate::Error> {
            crate::runner::define_interface_probe!(@precheck options $(, |$pre_opts| $pre_body)?);
            crate::runner::run_interface_probe(&$runner(options), format, cancelled, output)
        }

        struct $runner<'a>(&'a $args);

        impl crate::runner::InterfaceProbe for $runner<'_> {
            fn operation(&self) -> &'static str {
                $operation
            }

            fn interface(&self) -> &l2_active_linux::InterfaceSelector {
                &crate::runner::define_interface_probe!(@scope self $(, |$scope_opts| $scope_expr)?).interface
            }

            #[cfg(target_os = "linux")]
            type Plan = $plan;
            #[cfg(target_os = "linux")]
            type Report = $report;

            #[cfg(target_os = "linux")]
            fn session(&self) -> &crate::SessionArgs {
                &crate::runner::define_interface_probe!(@scope self $(, |$scope_opts| $scope_expr)?).session
            }

            #[cfg(target_os = "linux")]
            fn prepare(
                &self,
                info: &l2_active_linux::InterfaceInfo,
                limits: l2_active::Limits,
            ) -> Result<Self::Plan, crate::Error> {
                let $prep_opts = self.0;
                let $prep_info = info;
                let $prep_limits = limits;
                $prep_body
            }

            #[cfg(target_os = "linux")]
            fn open(
                &self,
                helper: &std::path::Path,
                info: &l2_active_linux::InterfaceInfo,
                plan: &Self::Plan,
                deadline: std::time::Instant,
                cancelled: &std::sync::atomic::AtomicBool,
            ) -> std::io::Result<l2_active_linux::HelperLink> {
                crate::runner::define_interface_probe!(
                    @open self, helper, info, plan, deadline, cancelled,
                    $open_kind: |$($open_args),+| $open_expr
                )
            }

            #[cfg(target_os = "linux")]
            fn collect(
                &self,
                plan: &Self::Plan,
                link: &mut l2_active_linux::HelperLink,
                cancelled: &std::sync::atomic::AtomicBool,
                deadline: std::time::Instant,
            ) -> Result<Self::Report, l2_active::RunError> {
                crate::runner::define_interface_probe!(
                    @collect plan, link, cancelled, deadline $(, |$c_plan, $c_link, $c_cancelled, $c_deadline| $c_body)?
                )
            }

            #[cfg(target_os = "linux")]
            fn write(
                &self,
                info: &l2_active_linux::InterfaceInfo,
                plan: &Self::Plan,
                report: &Self::Report,
                close_error: Option<&std::io::Error>,
                format: crate::OutputFormat,
                output: &mut impl std::io::Write,
            ) -> Result<crate::ActiveOutcome, crate::Error> {
                let $w_opts = self.0;
                let $w_info = info;
                let $w_plan = plan;
                let $w_report = report;
                let $w_close = close_error;
                let $w_format = format;
                let $w_out = output;
                $w_body
            }
        }
    };
}

macro_rules! define_observer {
    (
        run: $run:ident,
        runner: $runner:ident,
        args: $args:ty,
        operation: $operation:expr,
        observe: |$obs_opts:ident| $obs_expr:expr,
        plan: $plan:ty,
        report: $report:ty,
        build: |$b_opts:ident, $b_prep:ident| $b_body:expr,
        open: |$o_opts:ident, $o_prep:ident, $o_plan:ident, $o_cancelled:ident| $o_body:expr,
        write: |$w_opts:ident, $w_ctx:ident, $w_report:ident, $w_format:ident, $w_out:ident| $w_body:expr $(,)?
    ) => {
        pub fn $run(
            options: &$args,
            format: crate::OutputFormat,
            cancelled: &std::sync::atomic::AtomicBool,
            output: &mut impl std::io::Write,
        ) -> Result<crate::ActiveOutcome, crate::Error> {
            crate::runner::run_observer(&$runner(options), format, cancelled, output)
        }

        struct $runner<'a>(&'a $args);

        impl crate::runner::ObserverSpec for $runner<'_> {
            fn operation(&self) -> &'static str {
                $operation
            }

            fn observe(&self) -> &crate::ObserveArgs {
                let $obs_opts = self.0;
                $obs_expr
            }

            #[cfg(target_os = "linux")]
            type Plan = $plan;
            #[cfg(target_os = "linux")]
            type Report = $report;

            #[cfg(target_os = "linux")]
            fn build(
                &self,
                prepared: &crate::observer_session::Prepared,
            ) -> Result<Self::Plan, crate::Error> {
                let $b_opts = self.0;
                let $b_prep = prepared;
                $b_body
            }

            #[cfg(target_os = "linux")]
            fn open(
                &self,
                prepared: &crate::observer_session::Prepared,
                plan: &Self::Plan,
                cancelled: &std::sync::atomic::AtomicBool,
            ) -> std::io::Result<l2_active_linux::HelperLink> {
                let $o_opts = self.0;
                let $o_prep = prepared;
                let $o_plan = plan;
                let $o_cancelled = cancelled;
                $o_body
            }

            #[cfg(target_os = "linux")]
            fn collect(
                &self,
                plan: &Self::Plan,
                link: &mut l2_active_linux::HelperLink,
                cancelled: &std::sync::atomic::AtomicBool,
                deadline: std::time::Instant,
            ) -> Result<Self::Report, l2_active::RunError> {
                plan.run_until(link, cancelled, deadline)
            }

            #[cfg(target_os = "linux")]
            fn write(
                &self,
                context: &crate::listen_output::collection::Context<'_>,
                report: &Self::Report,
                format: crate::OutputFormat,
                output: &mut impl std::io::Write,
            ) -> Result<crate::ActiveOutcome, crate::Error> {
                let $w_opts = self.0;
                let $w_ctx = context;
                let $w_report = report;
                let $w_format = format;
                let $w_out = output;
                $w_body
            }
        }
    };
}

macro_rules! define_probe {
    (@preflight $op:expr, $self:ident) => {
        crate::runner::Preflight::new($op, &$self.0.scope.interface)
    };
    (@preflight $op:expr, $self:ident, |$t_opts:ident| $t_expr:expr) => {{
        let $t_opts = $self.0;
        crate::runner::Preflight::new($op, &$self.0.scope.interface).with_target($t_expr)
    }};
    (@precheck $options:ident) => {};
    (@precheck $options:ident, |$opts:ident| $body:expr) => {{
        let $opts = $options;
        $body?;
    }};
    (@run_until ; $runner:ident, $args:ty $(, precheck: |$pre_opts:ident| $pre_body:expr)?) => {};
    (@run_until $test_flag:ident ; $runner:ident, $args:ty $(, precheck: |$pre_opts:ident| $pre_body:expr)?) => {
        #[cfg(all(test, target_os = "linux"))]
        pub fn run_until(
            options: &$args,
            limits: l2_active::Limits,
            deadline: std::time::Instant,
            format: crate::OutputFormat,
            cancelled: &std::sync::atomic::AtomicBool,
            output: &mut impl std::io::Write,
        ) -> Result<crate::ActiveOutcome, crate::Error> {
            let _ = stringify!($test_flag);
            crate::runner::define_probe!(@precheck options $(, |$pre_opts| $pre_body)?);
            crate::runner::run_probe_until(&$runner(options), limits, deadline, format, cancelled, output)
        }
    };
    (
        run: $run:ident,
        $(test_run_until: $test_flag:ident,)?
        runner: $runner:ident,
        args: $args:ty,
        operation: $operation:expr,
        $(target: |$t_opts:ident| $t_expr:expr,)?
        $(precheck: |$pre_opts:ident| $pre_body:expr,)?
        info: $info:ty,
        plan: $plan:ty,
        report: $report:ty,
        discover: |$d_opts:ident, $d_lookup:ident, $d_cancelled:ident| $d_body:expr,
        prepare: |$prep_opts:ident, $prep_info:ident, $prep_limits:ident| $prep_body:expr,
        open: |$o_opts:ident, $o_helper:ident, $o_info:ident, $o_plan:ident, $o_deadline:ident, $o_cancelled:ident| $o_body:expr,
        write: |$w_opts:ident, $w_info:ident, $w_plan:ident, $w_report:ident, $w_close:ident, $w_format:ident, $w_out:ident| $w_body:expr $(,)?
    ) => {
        pub fn $run(
            options: &$args,
            format: crate::OutputFormat,
            cancelled: &std::sync::atomic::AtomicBool,
            output: &mut impl std::io::Write,
        ) -> Result<crate::ActiveOutcome, crate::Error> {
            crate::runner::define_probe!(@precheck options $(, |$pre_opts| $pre_body)?);
            crate::runner::run_probe(&$runner(options), format, cancelled, output)
        }

        crate::runner::define_probe!(@run_until $($test_flag)? ; $runner, $args $(, precheck: |$pre_opts| $pre_body)?);

        struct $runner<'a>(&'a $args);

        impl crate::runner::ProbeSpec for $runner<'_> {
            fn preflight(&self) -> crate::runner::Preflight<'_> {
                crate::runner::define_probe!(@preflight $operation, self $(, |$t_opts| $t_expr)?)
            }

            #[cfg(target_os = "linux")]
            type Info = $info;
            #[cfg(target_os = "linux")]
            type Plan = $plan;
            #[cfg(target_os = "linux")]
            type Report = $report;

            #[cfg(target_os = "linux")]
            fn session(&self) -> &crate::SessionArgs {
                &self.0.scope.session
            }

            #[cfg(target_os = "linux")]
            fn discover(
                &self,
                lookup: std::time::Instant,
                cancelled: &std::sync::atomic::AtomicBool,
            ) -> std::io::Result<Self::Info> {
                let $d_opts = self.0;
                let $d_lookup = lookup;
                let $d_cancelled = cancelled;
                $d_body
            }

            #[cfg(target_os = "linux")]
            fn prepare(
                &self,
                info: &Self::Info,
                limits: l2_active::Limits,
            ) -> Result<Self::Plan, crate::Error> {
                let $prep_opts = self.0;
                let $prep_info = info;
                let $prep_limits = limits;
                $prep_body
            }

            #[cfg(target_os = "linux")]
            fn open(
                &self,
                helper: &std::path::Path,
                info: &Self::Info,
                plan: &Self::Plan,
                deadline: std::time::Instant,
                cancelled: &std::sync::atomic::AtomicBool,
            ) -> std::io::Result<l2_active_linux::HelperLink> {
                let $o_opts = self.0;
                let $o_helper = helper;
                let $o_info = info;
                let $o_plan = plan;
                let $o_deadline = deadline;
                let $o_cancelled = cancelled;
                $o_body
            }

            #[cfg(target_os = "linux")]
            fn collect(
                &self,
                plan: &Self::Plan,
                link: &mut l2_active_linux::HelperLink,
                cancelled: &std::sync::atomic::AtomicBool,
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
                close_error: Option<&std::io::Error>,
                format: crate::OutputFormat,
                output: &mut impl std::io::Write,
            ) -> Result<crate::ActiveOutcome, crate::Error> {
                let $w_opts = self.0;
                let $w_info = info;
                let $w_plan = plan;
                let $w_report = report;
                let $w_close = close_error;
                let $w_format = format;
                let $w_out = output;
                $w_body
            }
        }
    };
}

pub(crate) use {define_interface_probe, define_observer, define_probe};
