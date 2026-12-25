//! Run bounded Cisco ISL observation and authenticated-canary assessment

#[cfg(target_os = "linux")]
use crate::Error;
use crate::{
    IslCanaryArgs, ObserveArgs,
    preflight::require_acknowledgements,
    runner::{define_interface_probe, define_observer},
};

define_observer! {
    run: run,
    runner: IslRunner,
    args: ObserveArgs,
    operation: "isl_observe",
    observe: |options| options,
    plan: l2_active::isl::IslMonitor,
    report: l2_active::isl::IslReport,
    build: |_options, prepared| Ok(l2_active::isl::IslMonitor::new(prepared.limits)),
    open: |options, prepared, plan, cancelled| {
        l2_active_linux::HelperLink::open_isl(
            &prepared.helper,
            &options.scope.interface,
            &prepared.info,
            plan,
            prepared.deadline,
            cancelled,
        )
    },
    write: |_options, context, report, format, output| {
        crate::listen_output::isl::write(context, report, format, output)
    },
}

define_interface_probe! {
    run: run_active,
    runner: IslCanaryRunner,
    args: IslCanaryArgs,
    operation: "isl_canary_assess",
    precheck: |options| require_acknowledgements(
        options.allow_isl_canary,
        options.dedicated_interface,
        "ISL canary assessment",
    ),
    plan: l2_active::isl::IslCanaryProbe,
    report: l2_active::isl::IslReport,
    prepare: |options, info, limits| {
        let source = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let (canary, key) = crate::canary_assess::fresh_canary()?;
        l2_active::isl::IslCanaryProbe::new(
            source,
            options.destination_mac,
            options.vlan,
            options.priority,
            options.port_index,
            &canary,
            &key,
            limits,
        )
        .map_err(Error::encoding)
    },
    open_consented: |options| (options.allow_isl_canary, options.dedicated_interface),
    write: |options, info, plan, report, close_error, format, output| {
        crate::state_assessment_output::write_isl_canary(
            options,
            info.vlan(),
            plan,
            report,
            close_error,
            format,
            output,
        )
    },
}
