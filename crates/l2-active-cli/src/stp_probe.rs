//! Execute bounded active spanning-tree guard and TCN assessments

#[cfg(target_os = "linux")]
use std::io;
use std::{io::Write, sync::atomic::AtomicBool};

use crate::{
    ActiveOutcome, Error, MstpArgs, OutputFormat, PvstArgs, StpAlternateArgs, StpGuardArgs,
    StpLoadArgs, StpTcnArgs,
    runner::{InterfaceProbe, run_interface_probe},
};
#[cfg(target_os = "linux")]
use crate::{StpLoadMode, preflight::require_acknowledgements};

pub fn run_load(
    options: &StpLoadArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&StpLoadRunner(options), format, cancelled, output)
}

pub fn run_alternate(
    options: &StpAlternateArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&StpAlternateRunner(options), format, cancelled, output)
}

pub fn run_mstp(
    options: &MstpArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&MstpRunner(options), format, cancelled, output)
}

pub fn run_pvst(
    options: &PvstArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&PvstRunner(options), format, cancelled, output)
}

struct MstpRunner<'a>(&'a MstpArgs);

impl InterfaceProbe for MstpRunner<'_> {
    fn operation(&self) -> &'static str {
        "mstp_assess"
    }
    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }
    #[cfg(target_os = "linux")]
    type Plan = l2_active::stp::MstpProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::stp::MstpReport;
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
            self.0.allow_mstp_advertisement,
            self.0.dedicated_interface,
            "MSTP assessment",
        )?;
        let source = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let port = std::num::NonZeroU16::new(self.0.port_number).ok_or_else(|| {
            Error::Scope(io::Error::new(
                io::ErrorKind::InvalidInput,
                "MSTP port number is zero",
            ))
        })?;
        let hops = std::num::NonZeroU8::new(self.0.remaining_hops).ok_or_else(|| {
            Error::Scope(io::Error::new(
                io::ErrorKind::InvalidInput,
                "MSTP remaining hops is zero",
            ))
        })?;
        let sends = std::num::NonZeroU8::new(self.0.sends).ok_or_else(|| {
            Error::Scope(io::Error::new(
                io::ErrorKind::InvalidInput,
                "MSTP send count is zero",
            ))
        })?;
        l2_active::stp::MstpProbe::new(
            source,
            self.0.external_root,
            self.0.regional_root,
            self.0.region_name.as_bytes(),
            self.0.revision,
            self.0.digest,
            self.0.external_root_cost,
            self.0.internal_root_cost,
            port,
            hops,
            sends,
            limits,
        )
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
        let acknowledgement = l2_active_linux::ActiveAssessmentAcknowledgement::new(
            self.0.allow_mstp_advertisement,
            self.0.dedicated_interface,
        )?;
        l2_active_linux::HelperLink::open_extended(
            helper,
            &self.0.interface,
            info,
            plan,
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
        crate::stp_extended_output::write_mstp(
            self.0,
            info.vlan(),
            plan,
            report,
            close_error,
            format,
            output,
        )
    }
}

struct PvstRunner<'a>(&'a PvstArgs);

impl InterfaceProbe for PvstRunner<'_> {
    fn operation(&self) -> &'static str {
        "pvst_assess"
    }
    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }
    #[cfg(target_os = "linux")]
    type Plan = l2_active::stp::PvstProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::stp::PvstReport;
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
            self.0.allow_pvst_advertisement,
            self.0.dedicated_interface,
            "PVST assessment",
        )?;
        let source = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        l2_active::stp::PvstProbe::new(source, self.0.root_mac, &self.0.vlan, limits)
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
        let acknowledgement = l2_active_linux::ActiveAssessmentAcknowledgement::new(
            self.0.allow_pvst_advertisement,
            self.0.dedicated_interface,
        )?;
        l2_active_linux::HelperLink::open_extended(
            helper,
            &self.0.interface,
            info,
            plan,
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
        crate::stp_extended_output::write_pvst(
            self.0,
            info.vlan(),
            plan,
            report,
            close_error,
            format,
            output,
        )
    }
}

struct StpLoadRunner<'a>(&'a StpLoadArgs);

impl InterfaceProbe for StpLoadRunner<'_> {
    fn operation(&self) -> &'static str {
        "stp_load_assess"
    }
    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }
    #[cfg(target_os = "linux")]
    type Plan = l2_active::stp::StpLoadProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::stp::StpReport;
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
            self.0.allow_control_plane_load,
            self.0.dedicated_interface,
            "STP load assessment",
        )?;
        let source = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let kind = match self.0.kind {
            StpLoadMode::Configuration => l2_active::stp::StpLoadKind::Configuration,
            StpLoadMode::TopologyChange => l2_active::stp::StpLoadKind::TopologyChange,
        };
        l2_active::stp::StpLoadProbe::new(source, kind, self.0.identity_count, limits)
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
        let acknowledgement = l2_active_linux::ActiveAssessmentAcknowledgement::new(
            self.0.allow_control_plane_load,
            self.0.dedicated_interface,
        )?;
        l2_active_linux::HelperLink::open_extended(
            helper,
            &self.0.interface,
            info,
            plan,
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
        crate::listen_output::write_stp_extended_probe(
            "stp_load_assess",
            "Observed BPDUs and local socket acceptance do not prove switch exhaustion, guard enforcement, or topology impact; correlate with switch telemetry",
            &context,
            report,
            u32::from(plan.identity_count()),
            format,
            output,
        )
    }
}

struct StpAlternateRunner<'a>(&'a StpAlternateArgs);

impl InterfaceProbe for StpAlternateRunner<'_> {
    fn operation(&self) -> &'static str {
        "stp_alternate_assess"
    }
    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }
    #[cfg(target_os = "linux")]
    type Plan = l2_active::stp::StpAlternateProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::stp::StpReport;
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
            self.0.allow_role_advertisement,
            self.0.dedicated_interface,
            "STP alternate-role assessment",
        )?;
        let source = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let cost = std::num::NonZeroU32::new(self.0.root_path_cost).ok_or_else(|| {
            Error::Scope(io::Error::new(
                io::ErrorKind::InvalidInput,
                "root path cost is zero",
            ))
        })?;
        let port = std::num::NonZeroU16::new(self.0.port_number).ok_or_else(|| {
            Error::Scope(io::Error::new(
                io::ErrorKind::InvalidInput,
                "port number is zero",
            ))
        })?;
        l2_active::stp::StpAlternateProbe::new(source, self.0.root_mac, cost, port, limits)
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
        let acknowledgement = l2_active_linux::ActiveAssessmentAcknowledgement::new(
            self.0.allow_role_advertisement,
            self.0.dedicated_interface,
        )?;
        l2_active_linux::HelperLink::open_extended(
            helper,
            &self.0.interface,
            info,
            plan,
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
        crate::listen_output::write_stp_extended_probe(
            "stp_alternate_assess",
            "Observed BPDUs and local socket acceptance do not prove that a switch accepted or acted on the advertised alternate role; correlate with switch state",
            &context,
            report,
            u32::from(l2_active::stp::STP_ALTERNATE_SENDS),
            format,
            output,
        )
    }
}

pub fn run(
    options: &StpGuardArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&StpRunner(options), format, cancelled, output)
}

pub fn run_tcn(
    options: &StpTcnArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&StpTcnRunner(options), format, cancelled, output)
}

struct StpTcnRunner<'a>(&'a StpTcnArgs);

impl InterfaceProbe for StpTcnRunner<'_> {
    fn operation(&self) -> &'static str {
        "stp_tcn_assess"
    }
    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }
    #[cfg(target_os = "linux")]
    type Plan = l2_active::stp::StpTcnProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::stp::StpReport;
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
            self.0.allow_topology_change,
            self.0.dedicated_interface,
            "STP TCN assessment",
        )?;
        let source = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        l2_active::stp::StpTcnProbe::new(source, limits)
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
        l2_active_linux::HelperLink::open_stp_tcn_probe(
            helper,
            &self.0.interface,
            info,
            plan,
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
        crate::listen_output::write_stp_tcn_probe(
            &self.0.interface,
            info.vlan(),
            plan.limits(),
            report,
            close_error,
            format,
            output,
        )
    }
}

struct StpRunner<'a>(&'a StpGuardArgs);

impl InterfaceProbe for StpRunner<'_> {
    fn operation(&self) -> &'static str {
        "stp_guard_assess"
    }
    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }
    #[cfg(target_os = "linux")]
    type Plan = l2_active::stp::StpGuardProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::stp::StpReport;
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
            self.0.allow_superior_bpdu,
            self.0.dedicated_interface,
            "STP guard assessment",
        )?;
        let source = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        l2_active::stp::StpGuardProbe::new(source, limits)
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
        l2_active_linux::HelperLink::open_stp_guard_probe(
            helper,
            &self.0.interface,
            info,
            plan,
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
        crate::listen_output::write_stp_probe(
            &context,
            plan.source_mac().bytes(),
            report,
            format,
            output,
        )
    }
}
