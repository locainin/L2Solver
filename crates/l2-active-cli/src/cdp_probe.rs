//! Execute bounded active CDP advertisement and load assessments

use crate::{CdpAdvertiseArgs, CdpLoadArgs, runner::define_interface_probe};
#[cfg(target_os = "linux")]
use crate::{Error, preflight::require_acknowledgements};

define_interface_probe! {
    run: run_load,
    runner: CdpLoadRunner,
    args: CdpLoadArgs,
    operation: "cdp_load",
    plan: l2_active::discovery::CdpLoadProbe,
    report: l2_active::discovery::DiscoveryReport,
    prepare: |options, info, limits| {
        require_acknowledgements(
            options.allow_neighbor_load,
            options.dedicated_interface,
            "CDP load assessment",
        )?;
        let source = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        l2_active::discovery::CdpLoadProbe::new(
            source,
            options.device_prefix.as_bytes(),
            options.port.as_bytes(),
            options.identity_count,
            limits,
        )
        .map_err(Error::encoding)
    },
    open: |options, helper, info, plan, deadline, cancelled| {
        l2_active_linux::HelperLink::open_cdp_load_probe(
            helper,
            &options.scope.interface,
            info,
            plan,
            deadline,
            cancelled,
        )
    },
    write: |options, info, plan, report, close_error, format, output| {
        let context = crate::listen_output::collection::Context::active(
            &options.scope.interface,
            info.vlan(),
            plan.limits(),
            close_error,
        );
        crate::listen_output::write_cdp_load_probe(&context, plan, report, format, output)
    },
}

define_interface_probe! {
    run: run,
    runner: CdpRunner,
    args: CdpAdvertiseArgs,
    operation: "cdp_advertise",
    plan: l2_active::discovery::CdpAdvertiseProbe,
    report: l2_active::discovery::DiscoveryReport,
    prepare: |options, info, limits| {
        require_acknowledgements(
            options.allow_cdp_advertisement,
            options.dedicated_interface,
            "CDP advertisement",
        )?;
        let source = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        l2_active::discovery::CdpAdvertiseProbe::new(
            source,
            options.device.as_bytes(),
            options.port.as_bytes(),
            limits,
        )
        .map_err(Error::encoding)
    },
    open: |options, helper, info, plan, deadline, cancelled| {
        l2_active_linux::HelperLink::open_cdp_advertise_probe(
            helper,
            &options.scope.interface,
            info,
            plan,
            deadline,
            cancelled,
        )
    },
    write: |options, info, plan, report, close_error, format, output| {
        let context = crate::listen_output::collection::Context::active(
            &options.scope.interface,
            info.vlan(),
            plan.limits(),
            close_error,
        );
        crate::listen_output::write_cdp_probe(&context, plan, report, format, output)
    },
}
