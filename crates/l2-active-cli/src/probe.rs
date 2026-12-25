//! Prepare a scoped ARP probe and use only the separately privileged helper

#[cfg(target_os = "linux")]
use crate::Error;
use crate::{ArpProbeArgs, runner::define_probe};

define_probe! {
    run: run,
    test_run_until: enabled,
    runner: ArpRunner,
    args: ArpProbeArgs,
    operation: "arp_probe",
    target: |options| options.target.into(),
    info: l2_active_linux::InterfaceInfo,
    plan: l2_active::ArpProbe,
    report: l2_active::ArpReport,
    discover: |options, lookup, cancelled| {
        l2_active_linux::discover_until(&options.scope.interface, lookup, cancelled)
    },
    prepare: |options, info, limits| {
        let source = l2_active_linux::select_arp_source(info, options.source_ip, options.target)
            .map_err(Error::Scope)?;
        let mac = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        l2_active::ArpProbe::new(mac, source, options.target, options.expected_mac, limits)
            .map_err(Error::Plan)
    },
    open: |options, helper, info, plan, deadline, cancelled| {
        // The worker rechecks this exact interface identity and plan before opening a socket
        l2_active_linux::HelperLink::open(
            helper,
            &options.scope.interface,
            info,
            plan,
            deadline,
            cancelled,
        )
    },
    write: |options, info, plan, report, close_error, format, output| {
        crate::arp_output::write(
            &options.scope.interface,
            info.vlan(),
            plan,
            report,
            close_error,
            format,
            output,
        )
    },
}
