//! Execute finite typed discovery lifecycle and policy assessments

use crate::{CdpRefreshArgs, DcbxArgs, LldpMedArgs, runner::define_interface_probe};
#[cfg(target_os = "linux")]
use crate::{Error, preflight::require_acknowledgements};

define_interface_probe! {
    run: run_cdp,
    runner: CdpRefreshRunner,
    args: CdpRefreshArgs,
    operation: "cdp_refresh_assess",
    plan: l2_active::discovery::CdpRefreshProbe,
    report: l2_active::discovery::DiscoveryReport,
    prepare: |options, info, limits| {
        require_acknowledgements(
            options.allow_cdp_refresh,
            options.dedicated_interface,
            "CDP refresh assessment",
        )?;
        let source = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let mut profile = l2_active::discovery::CdpProfile::new(
            options.device.as_bytes(),
            options.port.as_bytes(),
        )
        .and_then(|profile| profile.with_version(options.version))
        .map_err(Error::encoding)?
        .with_hold_seconds(options.hold_seconds)
        .with_capabilities(options.capabilities);
        if let Some(address) = options.address {
            profile = profile.with_address(address);
        }
        if let Some(software) = &options.software {
            profile = profile
                .with_software(software.as_bytes())
                .map_err(Error::encoding)?;
        }
        if let Some(platform) = &options.platform {
            profile = profile
                .with_platform(platform.as_bytes())
                .map_err(Error::encoding)?;
        }
        l2_active::discovery::CdpRefreshProbe::new(source, profile, options.sends, limits)
            .map_err(Error::encoding)
    },
    open_consented: |options| (options.allow_cdp_refresh, options.dedicated_interface),
    write: |options, info, plan, report, close_error, format, output| {
        let context = crate::listen_output::collection::Context::active(
            &options.scope.interface,
            info.vlan(),
            plan.advertisement().limits(),
            close_error,
        );
        crate::listen_output::write_cdp_refresh(&context, plan, report, format, output)
    },
}

define_interface_probe! {
    run: run_lldp_med,
    runner: LldpMedRunner,
    args: LldpMedArgs,
    operation: "lldp_med_assess",
    plan: l2_active::discovery::LldpMedProbe,
    report: l2_active::discovery::LldpMedReport,
    prepare: |options, info, limits| {
        require_acknowledgements(
            options.allow_lldp_med_advertisement,
            options.dedicated_interface,
            "LLDP-MED assessment",
        )?;
        let source = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let profile = l2_active::discovery::LldpMedProfile::new(
            options.port.as_bytes(),
            options.ttl_seconds,
            options.application,
            !options.untagged,
            options.vlan,
            options.priority,
            options.dscp,
        )
        .map_err(Error::encoding)?;
        l2_active::discovery::LldpMedProbe::new(source, profile, options.sends, limits)
            .map_err(Error::encoding)
    },
    open_consented: |options| (options.allow_lldp_med_advertisement, options.dedicated_interface),
    write: |options, info, plan, report, close_error, format, output| {
        let context = crate::listen_output::collection::Context::active(
            &options.scope.interface,
            info.vlan(),
            plan.limits(),
            close_error,
        );
        crate::listen_output::write_lldp_med(&context, plan, report, format, output)
    },
}

define_interface_probe! {
    run: run_dcbx,
    runner: DcbxRunner,
    args: DcbxArgs,
    operation: "dcbx_assess",
    plan: l2_active::discovery::DcbxProbe,
    report: l2_active::discovery::DcbxReport,
    prepare: |options, info, limits| {
        require_acknowledgements(
            options.allow_dcbx_advertisement,
            options.dedicated_interface,
            "DCBX assessment",
        )?;
        let source = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let ets = l2_active::discovery::DcbxEts::new(
            options.ets_willing,
            options.credit_based_shaper,
            options.max_traffic_classes,
            options.priority_to_class,
            options.class_bandwidth,
            options.algorithms,
        )
        .map_err(Error::encoding)?;
        let pfc = l2_active::discovery::DcbxPfc::new(
            options.pfc_willing,
            options.macsec_bypass_capable,
            options.pfc_traffic_classes,
            options.enabled_priorities,
        )
        .map_err(Error::encoding)?;
        let profile = l2_active::discovery::DcbxProfile::new(
            options.port.as_bytes(),
            options.ttl_seconds,
            ets,
            pfc,
            options.application.clone(),
        )
        .map_err(Error::encoding)?;
        l2_active::discovery::DcbxProbe::new(source, profile, options.sends, limits)
            .map_err(Error::encoding)
    },
    open_consented: |options| (options.allow_dcbx_advertisement, options.dedicated_interface),
    write: |options, info, plan, report, close_error, format, output| {
        let context = crate::listen_output::collection::Context::active(
            &options.scope.interface,
            info.vlan(),
            plan.limits(),
            close_error,
        );
        crate::listen_output::write_dcbx(&context, plan, report, format, output)
    },
}
