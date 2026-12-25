//! Execute bounded active spanning-tree guard, TCN, load, alternate, MSTP, and PVST+ assessments

use crate::{
    MstpArgs, PvstArgs, StpAlternateArgs, StpGuardArgs, StpLoadArgs, StpTcnArgs,
    runner::define_interface_probe,
};
#[cfg(target_os = "linux")]
use crate::{StpLoadMode, preflight::require_acknowledgements};

define_interface_probe! {
    run: run_mstp,
    runner: MstpRunner,
    args: MstpArgs,
    operation: "mstp_assess",
    plan: l2_active::stp::MstpProbe,
    report: l2_active::stp::MstpReport,
    prepare: |options, info, limits| {
        require_acknowledgements(
            options.allow_mstp_advertisement,
            options.dedicated_interface,
            "MSTP assessment",
        )?;
        let source = l2_core::MacAddress::new(info.mac()).map_err(crate::Error::Address)?;
        l2_active::stp::MstpProbe::new(
            source,
            options.external_root,
            options.regional_root,
            options.region_name.as_bytes(),
            options.revision,
            options.digest,
            options.external_root_cost,
            options.internal_root_cost,
            options.port_number,
            options.remaining_hops,
            options.sends,
            limits,
        )
        .map_err(crate::Error::encoding)
    },
    open_consented: |options| (options.allow_mstp_advertisement, options.dedicated_interface),
    write: |options, info, plan, report, close_error, format, output| {
        crate::stp_extended_output::write_mstp(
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

define_interface_probe! {
    run: run_pvst,
    runner: PvstRunner,
    args: PvstArgs,
    operation: "pvst_assess",
    plan: l2_active::stp::PvstProbe,
    report: l2_active::stp::PvstReport,
    prepare: |options, info, limits| {
        require_acknowledgements(
            options.allow_pvst_advertisement,
            options.dedicated_interface,
            "PVST assessment",
        )?;
        let source = l2_core::MacAddress::new(info.mac()).map_err(crate::Error::Address)?;
        l2_active::stp::PvstProbe::new(source, options.root_mac, &options.vlan, limits)
            .map_err(crate::Error::encoding)
    },
    open_consented: |options| (options.allow_pvst_advertisement, options.dedicated_interface),
    write: |options, info, plan, report, close_error, format, output| {
        crate::stp_extended_output::write_pvst(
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

define_interface_probe! {
    run: run_load,
    runner: StpLoadRunner,
    args: StpLoadArgs,
    operation: "stp_load_assess",
    plan: l2_active::stp::StpLoadProbe,
    report: l2_active::stp::StpReport,
    prepare: |options, info, limits| {
        require_acknowledgements(
            options.allow_control_plane_load,
            options.dedicated_interface,
            "STP load assessment",
        )?;
        let source = l2_core::MacAddress::new(info.mac()).map_err(crate::Error::Address)?;
        let kind = match options.kind {
            StpLoadMode::Configuration => l2_active::stp::StpLoadKind::Configuration,
            StpLoadMode::TopologyChange => l2_active::stp::StpLoadKind::TopologyChange,
        };
        l2_active::stp::StpLoadProbe::new(source, kind, options.identity_count, limits)
            .map_err(crate::Error::encoding)
    },
    open_consented: |options| (options.allow_control_plane_load, options.dedicated_interface),
    write: |options, info, plan, report, close_error, format, output| {
        let context = crate::listen_output::collection::Context::active(
            &options.scope.interface,
            info.vlan(),
            plan.limits(),
            close_error,
        );
        crate::listen_output::write_stp_extended_probe(
            "stp_load_assess",
            "Observed BPDUs and local socket acceptance do not prove switch exhaustion, guard enforcement, or topology impact; correlate with switch telemetry",
            &context,
            report,
            u32::from(plan.identity_count()),
            format,
            output,
        )
    },
}

define_interface_probe! {
    run: run_alternate,
    runner: StpAlternateRunner,
    args: StpAlternateArgs,
    operation: "stp_alternate_assess",
    plan: l2_active::stp::StpAlternateProbe,
    report: l2_active::stp::StpReport,
    prepare: |options, info, limits| {
        require_acknowledgements(
            options.allow_role_advertisement,
            options.dedicated_interface,
            "STP alternate-role assessment",
        )?;
        let source = l2_core::MacAddress::new(info.mac()).map_err(crate::Error::Address)?;
        l2_active::stp::StpAlternateProbe::new(
            source,
            options.root_mac,
            options.root_path_cost,
            options.port_number,
            limits,
        )
        .map_err(crate::Error::encoding)
    },
    open_consented: |options| (options.allow_role_advertisement, options.dedicated_interface),
    write: |options, info, plan, report, close_error, format, output| {
        let context = crate::listen_output::collection::Context::active(
            &options.scope.interface,
            info.vlan(),
            plan.limits(),
            close_error,
        );
        crate::listen_output::write_stp_extended_probe(
            "stp_alternate_assess",
            "Observed BPDUs and local socket acceptance do not prove that a switch accepted or acted on the advertised alternate role; correlate with switch state",
            &context,
            report,
            u32::from(l2_active::stp::STP_ALTERNATE_SENDS),
            format,
            output,
        )
    },
}

define_interface_probe! {
    run: run_tcn,
    runner: StpTcnRunner,
    args: StpTcnArgs,
    operation: "stp_tcn_assess",
    plan: l2_active::stp::StpTcnProbe,
    report: l2_active::stp::StpReport,
    prepare: |options, info, limits| {
        require_acknowledgements(
            options.allow_topology_change,
            options.dedicated_interface,
            "STP TCN assessment",
        )?;
        let source = l2_core::MacAddress::new(info.mac()).map_err(crate::Error::Address)?;
        l2_active::stp::StpTcnProbe::new(source, limits).map_err(crate::Error::encoding)
    },
    open: |options, helper, info, plan, deadline, cancelled| {
        l2_active_linux::HelperLink::open_stp_tcn_probe(
            helper,
            &options.scope.interface,
            info,
            plan,
            deadline,
            cancelled,
        )
    },
    write: |options, info, plan, report, close_error, format, output| {
        crate::listen_output::write_stp_tcn_probe(
            &options.scope.interface,
            info.vlan(),
            plan.limits(),
            report,
            close_error,
            format,
            output,
        )
    },
}

define_interface_probe! {
    run: run,
    runner: StpRunner,
    args: StpGuardArgs,
    operation: "stp_guard_assess",
    plan: l2_active::stp::StpGuardProbe,
    report: l2_active::stp::StpReport,
    prepare: |options, info, limits| {
        require_acknowledgements(
            options.allow_superior_bpdu,
            options.dedicated_interface,
            "STP guard assessment",
        )?;
        let source = l2_core::MacAddress::new(info.mac()).map_err(crate::Error::Address)?;
        l2_active::stp::StpGuardProbe::new(source, limits).map_err(crate::Error::encoding)
    },
    open: |options, helper, info, plan, deadline, cancelled| {
        l2_active_linux::HelperLink::open_stp_guard_probe(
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
        crate::listen_output::write_stp_probe(
            &context,
            plan.source_mac().bytes(),
            report,
            format,
            output,
        )
    },
}
