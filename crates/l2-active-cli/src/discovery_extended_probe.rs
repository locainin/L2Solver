//! Execute finite typed discovery lifecycle and policy assessments

#[cfg(target_os = "linux")]
use std::io;
use std::{io::Write, sync::atomic::AtomicBool};

#[cfg(target_os = "linux")]
use crate::preflight::require_acknowledgements;
use crate::{
    ActiveOutcome, CdpRefreshArgs, DcbxArgs, Error, LldpMedArgs, OutputFormat,
    runner::{InterfaceProbe, run_interface_probe},
};

pub fn run_cdp(
    options: &CdpRefreshArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&CdpRefreshRunner(options), format, cancelled, output)
}

pub fn run_lldp_med(
    options: &LldpMedArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&LldpMedRunner(options), format, cancelled, output)
}

pub fn run_dcbx(
    options: &DcbxArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&DcbxRunner(options), format, cancelled, output)
}

struct CdpRefreshRunner<'a>(&'a CdpRefreshArgs);

impl InterfaceProbe for CdpRefreshRunner<'_> {
    fn operation(&self) -> &'static str {
        "cdp_refresh_assess"
    }

    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }

    #[cfg(target_os = "linux")]
    type Plan = l2_active::discovery::CdpRefreshProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::discovery::DiscoveryReport;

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
        require_acknowledgements(
            self.0.allow_cdp_refresh,
            self.0.dedicated_interface,
            "CDP refresh assessment",
        )?;
        let source = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let mut profile =
            l2_active::discovery::CdpProfile::new(self.0.device.as_bytes(), self.0.port.as_bytes())
                .and_then(|profile| profile.with_version(self.0.version))
                .map_err(|error| Error::Encoding(io::Error::other(error)))?
                .with_hold_seconds(self.0.hold_seconds)
                .with_capabilities(self.0.capabilities);
        if let Some(address) = self.0.address {
            profile = profile.with_address(address);
        }
        if let Some(software) = &self.0.software {
            profile = profile
                .with_software(software.as_bytes())
                .map_err(|error| Error::Encoding(io::Error::other(error)))?;
        }
        if let Some(platform) = &self.0.platform {
            profile = profile
                .with_platform(platform.as_bytes())
                .map_err(|error| Error::Encoding(io::Error::other(error)))?;
        }
        l2_active::discovery::CdpRefreshProbe::new(source, profile, self.0.sends, limits)
            .map_err(|error| Error::Encoding(io::Error::other(error)))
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
        l2_active_linux::HelperLink::open_extended(
            helper,
            &self.0.interface,
            info,
            plan,
            Some(l2_active_linux::ActiveAssessmentAcknowledgement::new(
                self.0.allow_cdp_refresh,
                self.0.dedicated_interface,
            )?),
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
        plan.run_until(link, cancelled, deadline)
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
        let context = crate::listen_output::collection::Context::active(
            &self.0.interface,
            info.vlan(),
            plan.advertisement().limits(),
            close_error,
        );
        crate::listen_output::write_cdp_refresh(&context, plan, report, format, output)
    }
}

struct LldpMedRunner<'a>(&'a LldpMedArgs);

impl InterfaceProbe for LldpMedRunner<'_> {
    fn operation(&self) -> &'static str {
        "lldp_med_assess"
    }

    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }

    #[cfg(target_os = "linux")]
    type Plan = l2_active::discovery::LldpMedProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::discovery::LldpMedReport;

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
        require_acknowledgements(
            self.0.allow_lldp_med_advertisement,
            self.0.dedicated_interface,
            "LLDP-MED assessment",
        )?;
        let source = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let profile = l2_active::discovery::LldpMedProfile::new(
            self.0.port.as_bytes(),
            self.0.ttl_seconds,
            self.0.application,
            !self.0.untagged,
            self.0.vlan,
            self.0.priority,
            self.0.dscp,
        )
        .map_err(|error| Error::Encoding(io::Error::other(error)))?;
        l2_active::discovery::LldpMedProbe::new(source, profile, self.0.sends, limits)
            .map_err(|error| Error::Encoding(io::Error::other(error)))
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
        l2_active_linux::HelperLink::open_extended(
            helper,
            &self.0.interface,
            info,
            plan,
            Some(l2_active_linux::ActiveAssessmentAcknowledgement::new(
                self.0.allow_lldp_med_advertisement,
                self.0.dedicated_interface,
            )?),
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
        plan.run_until(link, cancelled, deadline)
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
        let context = crate::listen_output::collection::Context::active(
            &self.0.interface,
            info.vlan(),
            plan.limits(),
            close_error,
        );
        crate::listen_output::write_lldp_med(&context, plan, report, format, output)
    }
}

struct DcbxRunner<'a>(&'a DcbxArgs);

impl InterfaceProbe for DcbxRunner<'_> {
    fn operation(&self) -> &'static str {
        "dcbx_assess"
    }

    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }

    #[cfg(target_os = "linux")]
    type Plan = l2_active::discovery::DcbxProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::discovery::DcbxReport;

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
        require_acknowledgements(
            self.0.allow_dcbx_advertisement,
            self.0.dedicated_interface,
            "DCBX assessment",
        )?;
        let source = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let ets = l2_active::discovery::DcbxEts::new(
            self.0.ets_willing,
            self.0.credit_based_shaper,
            self.0.max_traffic_classes,
            self.0.priority_to_class,
            self.0.class_bandwidth,
            self.0.algorithms,
        )
        .map_err(|error| Error::Encoding(io::Error::other(error)))?;
        let pfc = l2_active::discovery::DcbxPfc::new(
            self.0.pfc_willing,
            self.0.macsec_bypass_capable,
            self.0.pfc_traffic_classes,
            self.0.enabled_priorities,
        )
        .map_err(|error| Error::Encoding(io::Error::other(error)))?;
        let profile = l2_active::discovery::DcbxProfile::new(
            self.0.port.as_bytes(),
            self.0.ttl_seconds,
            ets,
            pfc,
            self.0.application.clone(),
        )
        .map_err(|error| Error::Encoding(io::Error::other(error)))?;
        l2_active::discovery::DcbxProbe::new(source, profile, self.0.sends, limits)
            .map_err(|error| Error::Encoding(io::Error::other(error)))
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
        l2_active_linux::HelperLink::open_extended(
            helper,
            &self.0.interface,
            info,
            plan,
            Some(l2_active_linux::ActiveAssessmentAcknowledgement::new(
                self.0.allow_dcbx_advertisement,
                self.0.dedicated_interface,
            )?),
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
        plan.run_until(link, cancelled, deadline)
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
        let context = crate::listen_output::collection::Context::active(
            &self.0.interface,
            info.vlan(),
            plan.limits(),
            close_error,
        );
        crate::listen_output::write_dcbx(&context, plan, report, format, output)
    }
}
