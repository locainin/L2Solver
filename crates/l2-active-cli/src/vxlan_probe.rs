//! Execute bounded authenticated VXLAN data-plane and MAC-mobility assessments

#[cfg(target_os = "linux")]
use std::{io, time::Duration};

#[cfg(target_os = "linux")]
use crate::Error;
use crate::{VxlanAssessArgs, preflight::require_acknowledgements, runner::define_interface_probe};

#[cfg(target_os = "linux")]
struct VxlanPlan {
    probe: l2_active::vxlan::VxlanProbe,
    key: l2_canary::SessionKey,
}

define_interface_probe! {
    run: run,
    runner: VxlanRunner,
    args: VxlanAssessArgs,
    operation: "vxlan_assess",
    precheck: |options| require_acknowledgements(
        options.allow_vxlan,
        options.dedicated_interface,
        "VXLAN assessment",
    ),
    plan: VxlanPlan,
    report: l2_active::vxlan::VxlanReport,
    prepare: |options, info, limits| {
        let count = options
            .mobility_source
            .len()
            .checked_add(1)
            .ok_or(Error::Allocation)?;
        let count = u8::try_from(count).map_err(|_| {
            Error::Scope(io::Error::new(
                io::ErrorKind::InvalidInput,
                "VXLAN assessment supports at most eight source VTEPs",
            ))
        })?;
        if count > l2_active::vxlan::VXLAN_MAX_MOBILITY_STEPS {
            return Err(Error::Scope(io::Error::new(
                io::ErrorKind::InvalidInput,
                "VXLAN assessment supports at most eight source VTEPs",
            )));
        }
        if count == 1 && options.interval_ms.is_some() {
            return Err(Error::Scope(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--interval-ms requires at least one --mobility-source",
            )));
        }
        let source_mac = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let source = l2_active::vxlan::VxlanEndpoint::new(source_mac, options.source_ip)
            .map_err(Error::encoding)?;
        let destination =
            l2_active::vxlan::VxlanEndpoint::new(options.destination_mac, options.destination_ip)
                .map_err(Error::encoding)?;
        let count = std::num::NonZeroU8::new(count).ok_or_else(|| {
            Error::Scope(io::Error::new(
                io::ErrorKind::InvalidInput,
                "VXLAN assessment requires at least one source VTEP",
            ))
        })?;
        let (canaries, key) = crate::canary_assess::fresh_canary_sequence(count)?;
        let probe = if count.get() == 1 {
            l2_active::vxlan::VxlanProbe::new_single(
                source,
                destination,
                options.vni,
                options.inner_source_mac,
                options.inner_destination_mac,
                canaries.first().ok_or(Error::Allocation)?,
                &key,
                limits,
            )
            .map_err(Error::encoding)?
        } else {
            let mut steps = Vec::new();
            steps
                .try_reserve_exact(usize::from(count.get()))
                .map_err(|_| Error::Allocation)?;
            steps.push(l2_active::vxlan::VxlanCanaryStep::new(
                source,
                *canaries.first().ok_or(Error::Allocation)?,
            ));
            for (scope, canary) in options.mobility_source.iter().zip(canaries.iter().skip(1)) {
                let endpoint = l2_active::vxlan::VxlanEndpoint::new(scope.mac(), scope.ip())
                    .map_err(Error::encoding)?;
                steps.push(l2_active::vxlan::VxlanCanaryStep::new(endpoint, *canary));
            }
            l2_active::vxlan::VxlanProbe::new_mobility(
                &steps,
                destination,
                options.vni,
                options.inner_source_mac,
                options.inner_destination_mac,
                &key,
                Duration::from_millis(options.interval_ms.unwrap_or(20)),
                limits,
            )
            .map_err(Error::encoding)?
        };
        Ok(VxlanPlan { probe, key })
    },
    open: |options, helper, info, plan, deadline, cancelled| {
        crate::session_options::open_consented(
            helper,
            &options.scope.interface,
            info,
            &plan.probe,
            (options.allow_vxlan, options.dedicated_interface),
            deadline,
            cancelled,
        )
    },
    collect: |plan, link, cancelled, deadline| {
        plan.probe.run_until(link, &plan.key, cancelled, deadline)
    },
    write: |options, info, plan, report, close_error, format, output| {
        crate::vxlan_output::write(
            options,
            info.vlan(),
            &plan.probe,
            report,
            close_error,
            format,
            output,
        )
    },
}
