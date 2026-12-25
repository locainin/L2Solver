//! Execute bounded typed link aggregation and integrity assessments

#[cfg(target_os = "linux")]
use std::{io, time::Duration};

#[cfg(target_os = "linux")]
use crate::{Error, preflight::require_acknowledgements};
use crate::{LacpArgs, PagpArgs, UdldArgs, runner::define_interface_probe};

define_interface_probe! {
    run: run_lacp,
    runner: LacpRunner,
    args: LacpArgs,
    operation: "lacp_assess",
    plan: l2_active::lacp::LacpProbe,
    report: l2_active::lacp::LacpReport,
    prepare: |options, info, limits| {
        require_acknowledgements(
            options.allow_lacp_advertisement,
            options.dedicated_interface,
            "LACP assessment",
        )?;
        let source = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let actor = l2_active::lacp::LacpParticipant::new(
            options.actor_system_priority,
            options.actor_system.unwrap_or(source),
            options.actor_key,
            options.actor_port_priority,
            options.actor_port,
            lacp_state(options.actor_state),
        )
        .map_err(Error::encoding)?;
        let partner = l2_active::lacp::LacpParticipant::new(
            options.partner_system_priority,
            options.partner_system,
            options.partner_key,
            options.partner_port_priority,
            options.partner_port,
            lacp_state(options.partner_state),
        )
        .map_err(Error::encoding)?;
        l2_active::lacp::LacpProbe::new(
            source,
            actor,
            partner,
            options.collector_max_delay,
            options.sends,
            Duration::from_millis(u64::from(options.interval_ms)),
            limits,
        )
        .map_err(Error::encoding)
    },
    open_consented: |options| (options.allow_lacp_advertisement, options.dedicated_interface),
    write: |options, info, plan, report, close_error, format, output| {
        crate::link_control_output::write_lacp(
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
    run: run_pagp,
    runner: PagpRunner,
    args: PagpArgs,
    operation: "pagp_assess",
    plan: l2_active::pagp::PagpProbe,
    report: l2_active::pagp::PagpReport,
    prepare: |options, info, limits| {
        require_acknowledgements(
            options.allow_pagp_advertisement,
            options.dedicated_interface,
            "PAgP assessment",
        )?;
        let source = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let local = l2_active::pagp::PagpParticipant::new(
            options.local_device.unwrap_or(source),
            options.local_learn,
            options.local_port_priority,
            options.local_port_ifindex,
            options.local_group_capability,
            options.local_group_ifindex,
        )
        .map_err(Error::encoding)?;
        let partner = options
            .partner_device
            .map(|device| {
                l2_active::pagp::PagpParticipant::new(
                    device,
                    options.partner_learn,
                    options.partner_port_priority,
                    options.partner_port_ifindex,
                    options.partner_group_capability,
                    options.partner_group_ifindex,
                )
            })
            .transpose()
            .map_err(Error::encoding)?;
        l2_active::pagp::PagpProbe::new(
            source,
            l2_active::pagp::PagpFlags::new(
                options.slow_hello,
                options.auto_mode,
                options.consistent_state,
            ),
            local,
            partner,
            options.partner_count,
            options.sends,
            Duration::from_millis(u64::from(options.interval_ms)),
            limits,
        )
        .map_err(Error::encoding)
    },
    open_consented: |options| (options.allow_pagp_advertisement, options.dedicated_interface),
    write: |options, info, plan, report, close_error, format, output| {
        crate::link_control_output::write_pagp(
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
    run: run_udld,
    runner: UdldRunner,
    args: UdldArgs,
    operation: "udld_assess",
    plan: l2_active::udld::UdldProbe,
    report: l2_active::udld::UdldReport,
    prepare: |options, info, limits| {
        require_acknowledgements(
            options.allow_udld_advertisement,
            options.dedicated_interface,
            "UDLD assessment",
        )?;
        let source = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let local =
            l2_active::udld::UdldIdentity::new(options.device.as_bytes(), options.port.as_bytes())
                .map_err(Error::encoding)?;
        let echo_peer = match (&options.echo_device, &options.echo_port) {
            (Some(device), Some(port)) => Some(
                l2_active::udld::UdldIdentity::new(device.as_bytes(), port.as_bytes())
                    .map_err(Error::encoding)?,
            ),
            (None, None) => None,
            _ => {
                return Err(Error::Encoding(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UDLD echo device and port must be supplied together",
                )));
            }
        };
        l2_active::udld::UdldProbe::new(
            source,
            options.opcode,
            l2_active::udld::UdldFlags::new(options.recommended_timeout, options.resynchronize),
            local,
            options.device_name.as_bytes(),
            echo_peer,
            options.message_interval,
            options.timeout_interval,
            options.initial_sequence,
            options.sends,
            Duration::from_millis(u64::from(options.interval_ms)),
            limits,
        )
        .map_err(Error::encoding)
    },
    open_consented: |options| (options.allow_udld_advertisement, options.dedicated_interface),
    write: |options, info, plan, report, close_error, format, output| {
        crate::link_control_output::write_udld(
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
const fn lacp_state(raw: u8) -> l2_active::lacp::LacpState {
    l2_active::lacp::LacpState::new(
        raw & 1 != 0,
        raw & 2 != 0,
        raw & 4 != 0,
        raw & 8 != 0,
        raw & 16 != 0,
        raw & 32 != 0,
        raw & 64 != 0,
        raw & 128 != 0,
    )
}
