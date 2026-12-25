//! Prepare and execute one bounded IPv6 Router Solicitation probe

#[cfg(target_os = "linux")]
use crate::Error;
use crate::{RouterProbeArgs, runner::define_probe};

define_probe! {
    run: run,
    runner: RouterRunner,
    args: RouterProbeArgs,
    operation: "ndp_router_probe",
    info: l2_active_linux::ndp::NdpInterfaceInfo,
    plan: l2_active::router::RouterProbe,
    report: l2_active::router::RouterReport,
    discover: |options, lookup, cancelled| {
        l2_active_linux::ndp::discover_until(&options.scope.interface, lookup, cancelled)
    },
    prepare: |options, info, limits| {
        let expected = (!options.expected_router.is_empty()).then(|| options.expected_router.clone());
        l2_active_linux::ndp::prepare_router(info, options.source_ip, expected, limits)
            .map_err(Error::Scope)
    },
    open: |options, helper, info, plan, deadline, cancelled| {
        l2_active_linux::HelperLink::open_router(
            helper,
            &options.scope.interface,
            info,
            plan,
            deadline,
            cancelled,
        )
    },
    write: |options, info, plan, report, close_error, format, output| {
        crate::router_output::write(
            options,
            info.interface().vlan(),
            plan,
            report,
            close_error,
            format,
            output,
        )
    },
}
