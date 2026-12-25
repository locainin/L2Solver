//! Declarative macros generating probe and observer CLI entry points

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
