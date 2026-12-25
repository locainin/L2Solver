//! Trigger and collect bounded, unauthenticated MKA posture through the typed helper

#[cfg(target_os = "linux")]
use crate::Error;
use crate::{Dot1xProbeArgs, preflight::require_acknowledgements, runner::define_interface_probe};

define_interface_probe! {
    run: run,
    runner: MkaRunner,
    args: Dot1xProbeArgs,
    operation: "mka_posture",
    precheck: |options| require_acknowledgements(
        options.allow_eapol_start,
        options.dedicated_interface,
        "MKA posture trigger",
    ),
    plan: l2_active::mka::MkaPostureProbe,
    report: l2_active::mka::MkaReport,
    prepare: |_options, info, limits| {
        let source = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        l2_active::mka::MkaPostureProbe::new(source, limits).map_err(Error::encoding)
    },
    open_consented: |options| (options.allow_eapol_start, options.dedicated_interface),
    write: |options, info, plan, report, close_error, format, output| {
        crate::mka_output::write(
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
