//! Prepare one DHCP discovery using the selected interface's own identity

#[cfg(target_os = "linux")]
use crate::Error;
use crate::{DhcpProbeArgs, runner::define_probe};

define_probe! {
    run: run,
    test_run_until: enabled,
    runner: DhcpRunner,
    args: DhcpProbeArgs,
    operation: "dhcp_probe",
    info: l2_active_linux::InterfaceInfo,
    plan: l2_active::dhcp::DhcpProbe,
    report: l2_active::dhcp::DhcpReport,
    discover: |options, lookup, cancelled| {
        l2_active_linux::discover_until(&options.scope.interface, lookup, cancelled)
    },
    prepare: |options, info, limits| {
        let source = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let allowed =
            (!options.expected_server.is_empty()).then_some(options.expected_server.as_slice());
        l2_active::dhcp::DhcpProbe::new(source, transaction()?, allowed, limits)
            .map_err(Error::DhcpPlan)
    },
    open: |options, helper, info, plan, deadline, cancelled| {
        l2_active_linux::HelperLink::open_dhcp(
            helper,
            &options.scope.interface,
            info,
            plan,
            deadline,
            cancelled,
        )
    },
    write: |options, info, plan, report, close_error, format, output| {
        crate::dhcp_output::write(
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

#[cfg(target_os = "linux")]
pub fn transaction() -> Result<std::num::NonZeroU32, Error> {
    for _ in 0..8 {
        let mut bytes = [0_u8; 4];
        getrandom::fill(&mut bytes)
            .map_err(|error| Error::Entropy(std::io::Error::other(error.to_string())))?;
        if let Some(value) = std::num::NonZeroU32::new(u32::from_ne_bytes(bytes)) {
            return Ok(value);
        }
    }
    Err(Error::Entropy(std::io::Error::other(
        "random source returned only zero transaction IDs",
    )))
}
