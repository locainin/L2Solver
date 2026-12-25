//! Internal boilerplate macros for deadline wrappers and redacted `Debug` formatting

/// Implement `pub fn run` delegating to `run_until` with `deadline_for(self.limits)`
macro_rules! impl_run_with_deadline {
    ($ty:ty, $report:ty) => {
        impl $ty {
            /// Run under the admitted timeout budget
            ///
            /// # Errors
            /// Returns preparation, allocation, or deadline errors before execution
            pub fn run(
                &self,
                link: &mut impl crate::ActiveLink,
                cancelled: &std::sync::atomic::AtomicBool,
            ) -> Result<$report, crate::RunError> {
                self.run_until(link, cancelled, crate::session::deadline_for(self.limits)?)
            }
        }
    };
}

/// Define a simple limits-only passive monitor backed by `session::collect_bounded`
macro_rules! define_simple_monitor {
    (
        $(#[$meta:meta])*
        pub struct $name:ident -> $report:ident,
        classify = $classify:expr
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub struct $name {
            limits: crate::Limits,
        }

        impl $name {
            /// Select finite duration and capture budgets
            #[must_use]
            pub const fn new(limits: crate::Limits) -> Self {
                Self { limits }
            }

            /// Return the admitted time and capture budgets
            #[must_use]
            pub const fn limits(self) -> crate::Limits {
                self.limits
            }

            /// Collect under a shared absolute deadline that cannot extend the limit
            ///
            /// # Errors
            /// Returns an allocation or deadline error before collection begins
            pub fn run_until(
                &self,
                link: &mut impl crate::ActiveLink,
                cancelled: &std::sync::atomic::AtomicBool,
                deadline: std::time::Instant,
            ) -> Result<$report, crate::RunError> {
                let collected = crate::session::collect_bounded(
                    link,
                    self.limits,
                    cancelled,
                    deadline,
                    $classify,
                )?;
                Ok($report {
                    observations: collected.observations,
                    unmatched_packets: collected.unmatched_packets,
                    summary: collected.summary,
                })
            }
        }

        impl_run_with_deadline!($name, $report);
    };
}

/// Implement redacted `fmt::Debug` displaying only non-sensitive metadata fields
macro_rules! impl_redacted_debug {
    ($ty:ty, |$s:ident| { $($name:literal => $val:expr),+ $(,)? }) => {
        impl std::fmt::Debug for $ty {
            fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                let $s = self;
                output
                    .debug_struct(stringify!($ty))
                    $(.field($name, &$val))+
                    .finish_non_exhaustive()
            }
        }
    };
}

/// Implement redacted `fmt::Debug` for a report whose `RunSummary` may hold sensitive backend text
macro_rules! impl_redacted_report_debug {
    ($ty:ty, |$s:ident| { $($name:literal => $val:expr),+ $(,)? }) => {
        impl std::fmt::Debug for $ty {
            fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                let $s = self;
                output
                    .debug_struct(stringify!($ty))
                    $(.field($name, &$val))+
                    .field("stop_reason", &$s.summary.stop_reason())
                    .field("received_packets", &$s.summary.received_packets())
                    .field("received_bytes", &$s.summary.received_bytes())
                    .field("capture_loss", &$s.summary.capture_loss())
                    .finish_non_exhaustive()
            }
        }
    };
}
