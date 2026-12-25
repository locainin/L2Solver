//! Execute the fixed active DTP trunk-negotiation assessment

#[cfg(target_os = "linux")]
use std::time::Duration;

use crate::{DtpNegotiateArgs, runner::define_interface_probe};
#[cfg(target_os = "linux")]
use crate::{Error, preflight::require_acknowledgements};

define_interface_probe! {
    run: run,
    runner: DtpRunner,
    args: DtpNegotiateArgs,
    operation: "dtp_negotiate",
    plan: l2_active::switching::dtp::DtpProbe,
    report: l2_active::switching::dtp::DtpReport,
    prepare: |options, info, limits| {
        require_acknowledgements(
            options.allow_trunk_negotiation,
            options.dedicated_interface,
            "DTP negotiation",
        )?;
        let source = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        l2_active::switching::dtp::DtpProbe::new(
            source,
            options.domain.as_bytes(),
            Duration::from_millis(options.interval_ms),
            limits,
        )
        .map_err(Error::encoding)
    },
    open: |options, helper, info, plan, deadline, cancelled| {
        l2_active_linux::HelperLink::open_dtp_probe(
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
        crate::listen_output::switching::write_dtp_probe(&context, plan, report, format, output)
    },
}
