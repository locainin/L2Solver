//! Execute bounded authenticated VXLAN data-plane and MAC-mobility assessments

#[cfg(target_os = "linux")]
use std::time::Duration;
use std::{io, io::Write, sync::atomic::AtomicBool};

use crate::{
    ActiveOutcome, Error, OutputFormat, VxlanAssessArgs,
    runner::{InterfaceProbe, run_interface_probe},
};

pub fn run(
    options: &VxlanAssessArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    if !options.allow_vxlan || !options.dedicated_interface {
        return Err(Error::Scope(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "VXLAN assessment requires disruption consent and a dedicated controlled interface",
        )));
    }
    run_interface_probe(&VxlanRunner(options), format, cancelled, output)
}

struct VxlanRunner<'a>(&'a VxlanAssessArgs);

#[cfg(target_os = "linux")]
struct VxlanPlan {
    probe: l2_active::vxlan::VxlanProbe,
    key: l2_canary::SessionKey,
}

impl InterfaceProbe for VxlanRunner<'_> {
    fn operation(&self) -> &'static str {
        "vxlan_assess"
    }

    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }

    #[cfg(target_os = "linux")]
    type Plan = VxlanPlan;
    #[cfg(target_os = "linux")]
    type Report = l2_active::vxlan::VxlanReport;

    #[cfg(target_os = "linux")]
    fn session(&self) -> &crate::SessionArgs {
        &self.0.session
    }

    #[cfg(target_os = "linux")]
    fn prepare(
        &self,
        info: &l2_active_linux::InterfaceInfo,
        limits: l2_active::Limits,
    ) -> Result<Self::Plan, Error> {
        let count = self
            .0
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
        if count == 1 && self.0.interval_ms.is_some() {
            return Err(Error::Scope(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--interval-ms requires at least one --mobility-source",
            )));
        }

        let source_mac = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let source = l2_active::vxlan::VxlanEndpoint::new(source_mac, self.0.source_ip)
            .map_err(Error::encoding)?;
        let destination =
            l2_active::vxlan::VxlanEndpoint::new(self.0.destination_mac, self.0.destination_ip)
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
                self.0.vni,
                self.0.inner_source_mac,
                self.0.inner_destination_mac,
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
            for (scope, canary) in self.0.mobility_source.iter().zip(canaries.iter().skip(1)) {
                let endpoint = l2_active::vxlan::VxlanEndpoint::new(scope.mac(), scope.ip())
                    .map_err(Error::encoding)?;
                steps.push(l2_active::vxlan::VxlanCanaryStep::new(endpoint, *canary));
            }
            l2_active::vxlan::VxlanProbe::new_mobility(
                &steps,
                destination,
                self.0.vni,
                self.0.inner_source_mac,
                self.0.inner_destination_mac,
                &key,
                Duration::from_millis(self.0.interval_ms.unwrap_or(20)),
                limits,
            )
            .map_err(Error::encoding)?
        };
        Ok(VxlanPlan { probe, key })
    }

    #[cfg(target_os = "linux")]
    fn open(
        &self,
        helper: &std::path::Path,
        info: &l2_active_linux::InterfaceInfo,
        plan: &Self::Plan,
        deadline: std::time::Instant,
        cancelled: &AtomicBool,
    ) -> io::Result<l2_active_linux::HelperLink> {
        let acknowledgement = l2_active_linux::ActiveAssessmentAcknowledgement::new(
            self.0.allow_vxlan,
            self.0.dedicated_interface,
        )?;
        l2_active_linux::HelperLink::open_extended(
            helper,
            &self.0.interface,
            info,
            &plan.probe,
            Some(acknowledgement),
            deadline,
            cancelled,
        )
    }

    #[cfg(target_os = "linux")]
    fn collect(
        &self,
        plan: &Self::Plan,
        link: &mut l2_active_linux::HelperLink,
        cancelled: &AtomicBool,
        deadline: std::time::Instant,
    ) -> Result<Self::Report, l2_active::RunError> {
        plan.probe.run_until(link, &plan.key, cancelled, deadline)
    }

    #[cfg(target_os = "linux")]
    fn write(
        &self,
        info: &l2_active_linux::InterfaceInfo,
        plan: &Self::Plan,
        report: &Self::Report,
        close_error: Option<&io::Error>,
        format: OutputFormat,
        output: &mut impl Write,
    ) -> Result<ActiveOutcome, Error> {
        crate::vxlan_output::write(
            self.0,
            info.vlan(),
            &plan.probe,
            report,
            close_error,
            format,
            output,
        )
    }
}
