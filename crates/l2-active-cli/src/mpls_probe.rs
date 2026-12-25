//! Execute MPLS observation and bounded active MPLS label-stack probes

#[cfg(target_os = "linux")]
use std::io;

#[cfg(target_os = "linux")]
use crate::{Error, MplsCommonArgs, preflight::require_acknowledgements};
use crate::{
    MplsIcmpEchoProbeArgs, MplsObserveArgs, MplsProbeArgs, MplsTcpSynProbeArgs,
    runner::{define_interface_probe, define_observer},
};

#[cfg(target_os = "linux")]
fn prepare_scope(
    common: &MplsCommonArgs,
    info: &l2_active_linux::InterfaceInfo,
) -> Result<
    (
        l2_core::MacAddress,
        l2_active::mpls::MplsProbeLabels,
        std::net::Ipv4Addr,
    ),
    Error,
> {
    require_acknowledgements(
        common.allow_mpls_probe,
        common.dedicated_interface,
        "MPLS probe",
    )?;
    if common.destination_mac.bytes() == info.mac() {
        return Err(Error::Scope(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MPLS destination MAC must differ from the selected interface",
        )));
    }
    let source_ip =
        l2_active_linux::select_ipv4_source(info, common.source_ip, common.destination_ip)
            .map_err(Error::Scope)?;
    let labels = match common.label.as_slice() {
        [single] => l2_active::mpls::MplsProbeLabels::Single(*single),
        [outer, inner] => l2_active::mpls::MplsProbeLabels::Double {
            outer: *outer,
            inner: *inner,
        },
        _ => {
            return Err(Error::Scope(io::Error::new(
                io::ErrorKind::InvalidInput,
                "MPLS probe requires one or two labels",
            )));
        }
    };
    Ok((
        l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?,
        labels,
        source_ip,
    ))
}

define_interface_probe! {
    run: run_tcp_syn,
    runner: MplsTcpSynRunner,
    args: MplsTcpSynProbeArgs,
    operation: "mpls_tcp_syn_probe",
    scope: |options| &options.common.scope,
    plan: l2_active::mpls::MplsTcpSynProbe,
    report: l2_active::mpls::MplsReport,
    prepare: |options, info, limits| {
        let (source_mac, labels, source_ip) = prepare_scope(&options.common, info)?;
        l2_active::mpls::MplsTcpSynProbe::new(
            source_mac,
            options.common.destination_mac,
            labels,
            source_ip,
            options.common.destination_ip,
            options.source_port,
            options.destination_port,
            options.sequence,
            limits,
        )
        .map_err(Error::encoding)
    },
    open: |options, helper, info, plan, deadline, cancelled| {
        l2_active_linux::HelperLink::open_mpls_tcp_syn_probe(
            helper,
            &options.common.scope.interface,
            info,
            plan,
            deadline,
            cancelled,
        )
    },
    write: |options, info, plan, report, close_error, format, output| {
        let context = crate::listen_output::collection::Context::active(
            &options.common.scope.interface,
            info.vlan(),
            plan.limits(),
            close_error,
        );
        crate::mpls_output::write_tcp_probe(&context, plan, report, format, output)
    },
}

define_interface_probe! {
    run: run_icmp_echo,
    runner: MplsIcmpEchoRunner,
    args: MplsIcmpEchoProbeArgs,
    operation: "mpls_icmp_echo_probe",
    scope: |options| &options.common.scope,
    plan: l2_active::mpls::MplsIcmpEchoProbe,
    report: l2_active::mpls::MplsReport,
    prepare: |options, info, limits| {
        let (source_mac, labels, source_ip) = prepare_scope(&options.common, info)?;
        l2_active::mpls::MplsIcmpEchoProbe::new(
            source_mac,
            options.common.destination_mac,
            labels,
            source_ip,
            options.common.destination_ip,
            options.identifier,
            options.sequence,
            limits,
        )
        .map_err(Error::encoding)
    },
    open: |options, helper, info, plan, deadline, cancelled| {
        l2_active_linux::HelperLink::open_mpls_icmp_echo_probe(
            helper,
            &options.common.scope.interface,
            info,
            plan,
            deadline,
            cancelled,
        )
    },
    write: |options, info, plan, report, close_error, format, output| {
        let context = crate::listen_output::collection::Context::active(
            &options.common.scope.interface,
            info.vlan(),
            plan.limits(),
            close_error,
        );
        crate::mpls_output::write_icmp_probe(&context, plan, report, format, output)
    },
}

define_interface_probe! {
    run: run_active,
    runner: MplsProbeRunner,
    args: MplsProbeArgs,
    operation: "mpls_udp_probe",
    scope: |options| &options.common.scope,
    plan: l2_active::mpls::MplsUdpProbe,
    report: l2_active::mpls::MplsReport,
    prepare: |options, info, limits| {
        let (source_mac, labels, source_ip) = prepare_scope(&options.common, info)?;
        let (canary, key) = crate::canary_assess::fresh_canary()?;
        l2_active::mpls::MplsUdpProbe::new(
            source_mac,
            options.common.destination_mac,
            labels,
            source_ip,
            options.common.destination_ip,
            options.source_port,
            options.destination_port,
            &canary,
            &key,
            limits,
        )
        .map_err(Error::encoding)
    },
    open: |options, helper, info, plan, deadline, cancelled| {
        l2_active_linux::HelperLink::open_mpls_udp_probe(
            helper,
            &options.common.scope.interface,
            info,
            plan,
            deadline,
            cancelled,
        )
    },
    write: |options, info, plan, report, close_error, format, output| {
        let context = crate::listen_output::collection::Context::active(
            &options.common.scope.interface,
            info.vlan(),
            plan.limits(),
            close_error,
        );
        crate::mpls_output::write_probe(&context, plan, report, format, output)
    },
}

define_observer! {
    run: run,
    runner: MplsRunner,
    args: MplsObserveArgs,
    operation: "mpls_observe",
    observe: |options| &options.observe,
    plan: l2_active::mpls::MplsMonitor,
    report: l2_active::mpls::MplsReport,
    build: |options, prepared| {
        // The helper verifies that the selected local MAC agrees with this monitor
        l2_active::mpls::MplsMonitor::new(
            prepared.info.mac(),
            options.expected_top_label,
            prepared.limits,
        )
        .map_err(|_| Error::CodesOnly {
            code: "invalid_scope",
            stage: "scope",
        })
    },
    open: |options, prepared, plan, cancelled| {
        l2_active_linux::HelperLink::open_mpls(
            &prepared.helper,
            &options.observe.scope.interface,
            &prepared.info,
            plan,
            prepared.deadline,
            cancelled,
        )
    },
    write: |_options, context, report, format, output| {
        crate::mpls_output::write(context, report, format, output)
    },
}
