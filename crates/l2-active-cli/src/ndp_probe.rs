//! Prepare one IPv6 neighbor probe with a pinned native interface

#[cfg(target_os = "linux")]
use crate::Error;
use crate::{NdpProbeArgs, runner::define_probe};

define_probe! {
    run: run,
    test_run_until: enabled,
    runner: NdpRunner,
    args: NdpProbeArgs,
    operation: "ndp_probe",
    target: |options| options.target.into(),
    info: l2_active_linux::ndp::NdpInterfaceInfo,
    plan: l2_active::NdpProbe,
    report: l2_active::NdpReport,
    discover: |options, lookup, cancelled| {
        l2_active_linux::ndp::discover_until(&options.scope.interface, lookup, cancelled)
    },
    prepare: |options, info, limits| {
        l2_active_linux::ndp::prepare(
            info,
            options.source_ip,
            options.target,
            options.expected_mac,
            limits,
        )
        .map_err(Error::Scope)
    },
    open: |options, helper, info, plan, deadline, cancelled| {
        // The helper repeats source assignment and scope validation before sending
        l2_active_linux::HelperLink::open_ndp(
            helper,
            &options.scope.interface,
            info,
            plan,
            deadline,
            cancelled,
        )
    },
    write: |options, info, plan, report, close_error, format, output| {
        crate::ndp_output::write(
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
