//! Send an explicitly acknowledged EAPOL Start on a dedicated interface

#[cfg(target_os = "linux")]
use crate::Error;
use crate::{Dot1xProbeArgs, preflight::require_acknowledgements, runner::define_probe};

define_probe! {
    run: run,
    test_run_until: enabled,
    runner: Dot1xRunner,
    args: Dot1xProbeArgs,
    operation: "dot1x_probe",
    precheck: |options| require_acknowledgements(
        options.allow_eapol_start,
        options.dedicated_interface,
        "EAPOL Start",
    ),
    info: l2_active_linux::InterfaceInfo,
    plan: l2_active::dot1x::Dot1xProbe,
    report: l2_active::dot1x::Dot1xReport,
    discover: |options, lookup, cancelled| {
        l2_active_linux::discover_until(&options.scope.interface, lookup, cancelled)
    },
    prepare: |_options, info, limits| {
        let source = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        l2_active::dot1x::Dot1xProbe::new(source, limits).map_err(Error::encoding)
    },
    open: |options, helper, info, plan, deadline, cancelled| {
        // The helper independently requires the dedication acknowledgement
        l2_active_linux::HelperLink::open_dot1x(
            helper,
            &options.scope.interface,
            info,
            plan,
            options.dedicated_interface,
            deadline,
            cancelled,
        )
    },
    write: |options, info, plan, report, close_error, format, output| {
        crate::dot1x_output::write(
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
