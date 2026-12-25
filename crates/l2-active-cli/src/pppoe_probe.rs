//! Execute one bounded `PPPoE` discovery exchange through the typed helper

#[cfg(target_os = "linux")]
use crate::Error;
use crate::{PppoeDiscoverArgs, runner::define_interface_probe};

define_interface_probe! {
    run: run,
    runner: PppoeRunner,
    args: PppoeDiscoverArgs,
    operation: "pppoe_discover",
    plan: l2_active::pppoe::PppoeDiscoveryProbe,
    report: l2_active::pppoe::PppoeDiscoveryReport,
    prepare: |options, info, limits| {
        let mut host_unique = [0_u8; 16];
        getrandom::fill(&mut host_unique)
            .map_err(|error| Error::Entropy(std::io::Error::other(error.to_string())))?;
        let source = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let expected = (!options.expected_access_concentrator.is_empty())
            .then(|| options.expected_access_concentrator.clone());
        l2_active::pppoe::PppoeDiscoveryProbe::new(
            source,
            options
                .service_name
                .as_deref()
                .unwrap_or_default()
                .as_bytes(),
            host_unique,
            expected,
            limits,
        )
        .map_err(Error::encoding)
    },
    open: |options, helper, info, plan, deadline, cancelled| {
        l2_active_linux::HelperLink::open_extended(
            helper,
            &options.scope.interface,
            info,
            plan,
            None,
            deadline,
            cancelled,
        )
    },
    write: |options, info, plan, report, close_error, format, output| {
        crate::pppoe_output::write(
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
