//! Prepare and execute one bounded `DHCPv6` Solicit probe

#[cfg(target_os = "linux")]
use crate::Error;
use crate::{Dhcpv6ProbeArgs, runner::define_probe};

define_probe! {
    run: run,
    runner: Dhcpv6Runner,
    args: Dhcpv6ProbeArgs,
    operation: "dhcpv6_probe",
    info: l2_active_linux::ndp::NdpInterfaceInfo,
    plan: l2_active::dhcpv6::Dhcpv6Probe,
    report: l2_active::dhcpv6::Dhcpv6Report,
    discover: |options, lookup, cancelled| {
        l2_active_linux::ndp::discover_until(&options.scope.interface, lookup, cancelled)
    },
    prepare: |options, info, limits| {
        let expected = (!options.expected_server.is_empty()).then(|| options.expected_server.clone());
        l2_active_linux::ndp::prepare_dhcpv6(
            info,
            options.source_ip,
            transaction()?,
            expected,
            limits,
        )
        .map_err(Error::Scope)
    },
    open: |options, helper, info, plan, deadline, cancelled| {
        l2_active_linux::HelperLink::open_dhcpv6(
            helper,
            &options.scope.interface,
            info,
            plan,
            deadline,
            cancelled,
        )
    },
    write: |options, info, plan, report, close_error, format, output| {
        crate::dhcpv6_output::write(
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

#[cfg(target_os = "linux")]
fn transaction() -> Result<[u8; 3], Error> {
    for _ in 0..8 {
        let mut bytes = [0_u8; 3];
        getrandom::fill(&mut bytes)
            .map_err(|error| Error::Entropy(std::io::Error::other(error.to_string())))?;
        if bytes != [0, 0, 0] {
            return Ok(bytes);
        }
    }
    Err(Error::Entropy(std::io::Error::other(
        "random source returned only zero DHCPv6 transaction IDs",
    )))
}
