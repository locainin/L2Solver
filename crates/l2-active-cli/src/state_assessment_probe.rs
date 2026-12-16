//! Execute finite RA Guard and tagged ARP assessment sequences through the typed helper

#[cfg(target_os = "linux")]
use std::{io, net::Ipv6Addr, time::Duration};
use std::{io::Write, sync::atomic::AtomicBool};

use crate::{
    ActiveOutcome, Dhcpv6ShieldArgs, Error, NeighborOverrideArgs, OutputFormat, RaGuardArgs,
    TaggedArpArgs,
    runner::{InterfaceProbe, run_interface_probe},
};
#[cfg(target_os = "linux")]
use crate::{Dhcpv6ShieldMessage, session_options::open_consented};

pub fn run_ra_guard(
    options: &RaGuardArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&RaGuardRunner(options), format, cancelled, output)
}

pub fn run_tagged_arp(
    options: &TaggedArpArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&TaggedArpRunner(options), format, cancelled, output)
}

pub fn run_dhcpv6_shield(
    options: &Dhcpv6ShieldArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&Dhcpv6ShieldRunner(options), format, cancelled, output)
}

pub fn run_neighbor_override(
    options: &NeighborOverrideArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&NeighborOverrideRunner(options), format, cancelled, output)
}

struct RaGuardRunner<'a>(&'a RaGuardArgs);

impl InterfaceProbe for RaGuardRunner<'_> {
    fn operation(&self) -> &'static str {
        "ra_guard_assess"
    }

    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }

    #[cfg(target_os = "linux")]
    type Plan = l2_active::router::RaGuardAssessment;
    #[cfg(target_os = "linux")]
    type Report = l2_active::RunSummary;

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
        require_consent(
            self.0.allow_ra_guard,
            self.0.dedicated_interface,
            "RA Guard assessment",
        )?;
        let source_ip = selected_link_local(info, self.0.source_ip)?;
        let source_mac = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        l2_active::router::RaGuardAssessment::new(
            source_mac,
            source_ip,
            self.0.prefix,
            self.0.prefix_len,
            Duration::from_secs(u64::from(self.0.router_lifetime_seconds)),
            Duration::from_secs(u64::from(self.0.valid_lifetime_seconds)),
            Duration::from_secs(u64::from(self.0.preferred_lifetime_seconds)),
            limits,
        )
        .map_err(Error::encoding)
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
        open_consented(
            helper,
            &self.0.interface,
            info,
            plan,
            (self.0.allow_ra_guard, self.0.dedicated_interface),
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
        crate::state_assessment_output::write_ra_guard(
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

struct TaggedArpRunner<'a>(&'a TaggedArpArgs);

impl InterfaceProbe for TaggedArpRunner<'_> {
    fn operation(&self) -> &'static str {
        "tagged_arp_assess"
    }

    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }

    #[cfg(target_os = "linux")]
    type Plan = l2_active::dot1q::TaggedArpAssessment;
    #[cfg(target_os = "linux")]
    type Report = l2_active::RunSummary;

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
        require_consent(
            self.0.allow_tagged_arp,
            self.0.dedicated_interface,
            "tagged ARP assessment",
        )?;
        if info.vlan().is_some() {
            return Err(Error::Scope(io::Error::new(
                io::ErrorKind::Unsupported,
                "explicit tagged ARP transmission requires a non-VLAN interface",
            )));
        }
        // Both addresses must be distinct on-link hosts under the same assigned interface scope.
        l2_active_linux::select_arp_source(info, None, self.0.claimed_ip).map_err(Error::Scope)?;
        l2_active_linux::select_arp_source(info, None, self.0.target_ip).map_err(Error::Scope)?;
        let assessor_mac = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        l2_active::dot1q::TaggedArpAssessment::new(
            assessor_mac,
            self.0.legitimate_owner_mac,
            self.0.target_mac,
            self.0.claimed_ip,
            self.0.target_ip,
            self.0.vlan,
            limits,
        )
        .map_err(Error::encoding)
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
        open_consented(
            helper,
            &self.0.interface,
            info,
            plan,
            (self.0.allow_tagged_arp, self.0.dedicated_interface),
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
        crate::state_assessment_output::write_tagged_arp(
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

struct Dhcpv6ShieldRunner<'a>(&'a Dhcpv6ShieldArgs);

impl InterfaceProbe for Dhcpv6ShieldRunner<'_> {
    fn operation(&self) -> &'static str {
        "dhcpv6_shield_assess"
    }

    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }

    #[cfg(target_os = "linux")]
    type Plan = l2_active::dhcpv6::Dhcpv6ShieldAssessment;
    #[cfg(target_os = "linux")]
    type Report = l2_active::RunSummary;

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
        require_consent(
            self.0.allow_dhcpv6_shield,
            self.0.dedicated_interface,
            "DHCPv6 Shield assessment",
        )?;
        let message = match self.0.message {
            Dhcpv6ShieldMessage::Advertise => l2_active::dhcpv6::Dhcpv6ServerMessage::Advertise,
            Dhcpv6ShieldMessage::Reply => l2_active::dhcpv6::Dhcpv6ServerMessage::Reply,
        };
        let client = l2_active::dhcpv6::Dhcpv6ClientTransaction::new(
            self.0.transaction,
            self.0.client_duid.as_bytes(),
            self.0.iaid,
        )
        .map_err(Error::encoding)?;
        let server_mac = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        l2_active::dhcpv6::Dhcpv6ShieldAssessment::new(
            message,
            client,
            server_mac,
            self.0.server_ip,
            self.0.server_duid.as_bytes(),
            self.0.client_mac,
            self.0.client_ip,
            self.0.offered_address,
            Duration::from_secs(u64::from(self.0.preferred_lifetime_seconds)),
            Duration::from_secs(u64::from(self.0.valid_lifetime_seconds)),
            limits,
        )
        .map_err(Error::encoding)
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
        open_consented(
            helper,
            &self.0.interface,
            info,
            plan,
            (self.0.allow_dhcpv6_shield, self.0.dedicated_interface),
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
        crate::state_assessment_output::write_dhcpv6_shield(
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

struct NeighborOverrideRunner<'a>(&'a NeighborOverrideArgs);

impl InterfaceProbe for NeighborOverrideRunner<'_> {
    fn operation(&self) -> &'static str {
        "neighbor_override_assess"
    }

    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }

    #[cfg(target_os = "linux")]
    type Plan = l2_active::NeighborOverrideAssessment;
    #[cfg(target_os = "linux")]
    type Report = l2_active::RunSummary;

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
        require_consent(
            self.0.allow_neighbor_override,
            self.0.dedicated_interface,
            "neighbor override assessment",
        )?;
        let claimant_mac = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        l2_active::NeighborOverrideAssessment::new(
            self.0.observer_mac,
            self.0.observer_ip,
            self.0.prefix_len,
            self.0.target_ip,
            claimant_mac,
            self.0.legitimate_owner_mac,
            limits,
        )
        .map_err(Error::encoding)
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
        open_consented(
            helper,
            &self.0.interface,
            info,
            plan,
            (self.0.allow_neighbor_override, self.0.dedicated_interface),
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
        crate::state_assessment_output::write_neighbor_override(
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

#[cfg(target_os = "linux")]
fn selected_link_local(
    info: &l2_active_linux::InterfaceInfo,
    requested: Option<Ipv6Addr>,
) -> Result<Ipv6Addr, Error> {
    if let Some(source) = requested {
        if source.is_unicast_link_local() && info.has_ipv6_address(source) {
            return Ok(source);
        }
        return Err(Error::Scope(io::Error::new(
            io::ErrorKind::InvalidInput,
            "RA Guard source must be an assigned link-local IPv6 address",
        )));
    }
    let mut sources = info
        .ipv6_assignments()
        .iter()
        .map(|assignment| assignment.address())
        .filter(Ipv6Addr::is_unicast_link_local);
    let source = sources.next().ok_or_else(|| {
        Error::Scope(io::Error::new(
            io::ErrorKind::InvalidInput,
            "selected interface has no assigned link-local IPv6 source",
        ))
    })?;
    if sources.next().is_some() {
        return Err(Error::Scope(io::Error::new(
            io::ErrorKind::InvalidInput,
            "multiple link-local IPv6 sources require --source-ip",
        )));
    }
    Ok(source)
}

#[cfg(target_os = "linux")]
fn require_consent(allowed: bool, dedicated: bool, label: &str) -> Result<(), Error> {
    l2_active_linux::ActiveAssessmentAcknowledgement::new(allowed, dedicated)
        .map(|_| ())
        .map_err(|error| {
            Error::Scope(io::Error::new(
                error.kind(),
                format!("{label} requires disruption consent and a dedicated interface"),
            ))
        })
}
