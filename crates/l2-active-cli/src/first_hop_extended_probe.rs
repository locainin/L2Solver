//! Execute typed first-hop advertisement and GLBP observation assessments

#[cfg(target_os = "linux")]
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::{NonZeroU8, NonZeroU16},
    time::Duration,
};
use std::{io::Write, sync::atomic::AtomicBool};

use crate::{
    ActiveOutcome, Error, GlbpAdvertiseArgs, GlbpObserveArgs, HsrpAdvertiseArgs, ObserveArgs,
    OutputFormat, VrrpAdvertiseArgs,
    runner::{InterfaceProbe, ObserverSpec, run_interface_probe, run_observer},
};
#[cfg(target_os = "linux")]
use crate::{
    GlbpStateArg, HsrpOpcodeArg, HsrpStateArg, preflight::require_acknowledgements,
    session_options::open_consented,
};

pub fn run_hsrp(
    options: &HsrpAdvertiseArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&HsrpRunner(options), format, cancelled, output)
}

pub fn run_vrrp(
    options: &VrrpAdvertiseArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&VrrpRunner(options), format, cancelled, output)
}

pub fn observe_glbp(
    options: &GlbpObserveArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_observer(&GlbpMonitorRunner(options), format, cancelled, output)
}

pub fn run_glbp(
    options: &GlbpAdvertiseArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&GlbpRunner(options), format, cancelled, output)
}

struct HsrpRunner<'a>(&'a HsrpAdvertiseArgs);

impl InterfaceProbe for HsrpRunner<'_> {
    fn operation(&self) -> &'static str {
        "hsrp_advertise"
    }

    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }

    #[cfg(target_os = "linux")]
    type Plan = l2_active::first_hop::hsrp::HsrpAdvertisementProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::first_hop::hsrp::HsrpReport;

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
            self.0.allow_hsrp_advertisement,
            self.0.dedicated_interface,
            "HSRP advertisement assessment",
        )?;
        let source_mac = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let source_ip =
            l2_active_linux::select_arp_source(info, self.0.source_ip, self.0.virtual_ip)
                .map_err(Error::Scope)?;
        let profile = l2_active::first_hop::hsrp::HsrpAdvertisementProfile::new(
            self.0.virtual_ip,
            self.0.group,
            self.0.hello_seconds,
            self.0.hold_seconds,
            self.0.priority,
            match self.0.opcode {
                HsrpOpcodeArg::Hello => l2_active::first_hop::hsrp::HsrpOpcode::Hello,
                HsrpOpcodeArg::Coup => l2_active::first_hop::hsrp::HsrpOpcode::Coup,
                HsrpOpcodeArg::Resign => l2_active::first_hop::hsrp::HsrpOpcode::Resign,
            },
            match self.0.state {
                HsrpStateArg::Speak => l2_active::first_hop::hsrp::HsrpState::Speak,
                HsrpStateArg::Standby => l2_active::first_hop::hsrp::HsrpState::Standby,
                HsrpStateArg::Active => l2_active::first_hop::hsrp::HsrpState::Active,
            },
            crate::hsrp_probe::authentication_file(self.0.authentication_file.as_deref())?,
        )
        .map_err(Error::encoding)?;
        l2_active::first_hop::hsrp::HsrpAdvertisementProbe::new(
            source_mac,
            source_ip,
            profile,
            nonzero_u8(self.0.sends, "HSRP send count")?,
            Duration::from_millis(u64::from(self.0.interval_ms)),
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
            (self.0.allow_hsrp_advertisement, self.0.dedicated_interface),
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
        crate::first_hop_extended_output::write_hsrp(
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

struct VrrpRunner<'a>(&'a VrrpAdvertiseArgs);

impl InterfaceProbe for VrrpRunner<'_> {
    fn operation(&self) -> &'static str {
        "vrrp_v3_advertise"
    }

    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }

    #[cfg(target_os = "linux")]
    type Plan = l2_active::first_hop::vrrp::VrrpV3Probe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::first_hop::vrrp::VrrpProbeReport;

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
            self.0.allow_vrrp_advertisement,
            self.0.dedicated_interface,
            "VRRPv3 advertisement assessment",
        )?;
        let repetitions = nonzero_u8(self.0.sends, "VRRPv3 send count")?;
        let interval = NonZeroU16::new(self.0.advertisement_interval_cs.get())
            .ok_or_else(|| Error::encoding(io::Error::other("zero advertisement interval")))?;
        let send_interval = Duration::from_millis(u64::from(self.0.interval_ms));
        match self.0.virtual_ip.first().copied() {
            Some(IpAddr::V4(first)) => {
                let addresses = ipv4_addresses(&self.0.virtual_ip)?;
                let explicit = match self.0.source_ip {
                    Some(IpAddr::V4(value)) => Some(value),
                    Some(IpAddr::V6(_)) => return Err(family_error()),
                    None => None,
                };
                let source = l2_active_linux::select_ipv4_source(info, explicit, first)
                    .map_err(Error::Scope)?;
                l2_active::first_hop::vrrp::VrrpV3Probe::ipv4(
                    source,
                    self.0.vrid,
                    self.0.priority,
                    interval,
                    &addresses,
                    repetitions,
                    send_interval,
                    limits,
                )
                .map_err(Error::encoding)
            }
            Some(IpAddr::V6(_)) => {
                let addresses = ipv6_addresses(&self.0.virtual_ip)?;
                let source = match self.0.source_ip {
                    Some(IpAddr::V6(value)) if info.has_ipv6_address(value) => value,
                    Some(IpAddr::V6(_)) => {
                        return Err(Error::Scope(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "VRRPv3 IPv6 source is not assigned to the selected interface",
                        )));
                    }
                    Some(IpAddr::V4(_)) => return Err(family_error()),
                    None => unique_link_local(info)?,
                };
                l2_active::first_hop::vrrp::VrrpV3Probe::ipv6(
                    source,
                    self.0.vrid,
                    self.0.priority,
                    interval,
                    &addresses,
                    repetitions,
                    send_interval,
                    limits,
                )
                .map_err(Error::encoding)
            }
            None => Err(family_error()),
        }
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
            (self.0.allow_vrrp_advertisement, self.0.dedicated_interface),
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
        crate::first_hop_extended_output::write_vrrp(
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

struct GlbpMonitorRunner<'a>(&'a GlbpObserveArgs);

impl ObserverSpec for GlbpMonitorRunner<'_> {
    fn operation(&self) -> &'static str {
        "glbp_observe"
    }

    fn observe(&self) -> &ObserveArgs {
        &self.0.observe
    }

    #[cfg(target_os = "linux")]
    type Plan = l2_active::first_hop::glbp::GlbpMonitor;
    #[cfg(target_os = "linux")]
    type Report = l2_active::first_hop::glbp::GlbpReport;

    #[cfg(target_os = "linux")]
    fn build(&self, prepared: &crate::observer_session::Prepared) -> Result<Self::Plan, Error> {
        Ok(l2_active::first_hop::glbp::GlbpMonitor::new(
            self.0.group,
            prepared.limits,
        ))
    }

    #[cfg(target_os = "linux")]
    fn open(
        &self,
        prepared: &crate::observer_session::Prepared,
        plan: &Self::Plan,
        cancelled: &AtomicBool,
    ) -> io::Result<l2_active_linux::HelperLink> {
        l2_active_linux::HelperLink::open_extended(
            &prepared.helper,
            &self.0.observe.interface,
            &prepared.info,
            plan,
            None,
            prepared.deadline,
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
        context: &crate::listen_output::collection::Context<'_>,
        report: &Self::Report,
        format: OutputFormat,
        output: &mut impl Write,
    ) -> Result<ActiveOutcome, Error> {
        crate::first_hop_extended_output::write_glbp_monitor(
            context,
            self.0.group,
            report,
            format,
            output,
        )
    }
}

struct GlbpRunner<'a>(&'a GlbpAdvertiseArgs);

impl InterfaceProbe for GlbpRunner<'_> {
    fn operation(&self) -> &'static str {
        "glbp_advertise"
    }

    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }

    #[cfg(target_os = "linux")]
    type Plan = l2_active::first_hop::glbp::GlbpProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::first_hop::glbp::GlbpReport;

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
            self.0.allow_glbp_advertisement,
            self.0.dedicated_interface,
            "GLBP advertisement assessment",
        )?;
        let source_mac = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let source_ip =
            l2_active_linux::select_arp_source(info, self.0.source_ip, self.0.virtual_ip)
                .map_err(Error::Scope)?;
        let profile = l2_active::first_hop::glbp::GlbpProfile::new(
            self.0.group,
            self.0.virtual_ip,
            match self.0.state {
                GlbpStateArg::Speak => l2_active::first_hop::glbp::GlbpGatewayState::Speak,
                GlbpStateArg::Active => l2_active::first_hop::glbp::GlbpGatewayState::Active,
            },
            self.0.priority,
            self.0.hello_ms,
            self.0.hold_ms,
            self.0.redirect_seconds,
            self.0.forwarder_timeout_seconds,
        )
        .map_err(Error::encoding)?;
        l2_active::first_hop::glbp::GlbpProbe::new(
            source_mac,
            source_ip,
            profile,
            nonzero_u8(self.0.sends, "GLBP send count")?,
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
            (self.0.allow_glbp_advertisement, self.0.dedicated_interface),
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
        crate::first_hop_extended_output::write_glbp_probe(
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
fn ipv4_addresses(values: &[IpAddr]) -> Result<Vec<Ipv4Addr>, Error> {
    values
        .iter()
        .map(|value| match value {
            IpAddr::V4(value) => Ok(*value),
            IpAddr::V6(_) => Err(family_error()),
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn ipv6_addresses(values: &[IpAddr]) -> Result<Vec<Ipv6Addr>, Error> {
    values
        .iter()
        .map(|value| match value {
            IpAddr::V6(value) => Ok(*value),
            IpAddr::V4(_) => Err(family_error()),
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn unique_link_local(info: &l2_active_linux::InterfaceInfo) -> Result<Ipv6Addr, Error> {
    let mut candidates = info
        .ipv6_assignments()
        .iter()
        .map(|assignment| assignment.address())
        .filter(Ipv6Addr::is_unicast_link_local);
    let source = candidates.next().ok_or_else(|| {
        Error::Scope(io::Error::new(
            io::ErrorKind::InvalidInput,
            "selected interface has no assigned link-local IPv6 source",
        ))
    })?;
    if candidates.next().is_some() {
        return Err(Error::Scope(io::Error::new(
            io::ErrorKind::InvalidInput,
            "multiple link-local IPv6 sources require --source-ip",
        )));
    }
    Ok(source)
}

#[cfg(target_os = "linux")]
fn family_error() -> Error {
    Error::Scope(io::Error::new(
        io::ErrorKind::InvalidInput,
        "VRRPv3 source and virtual addresses must use one IP family",
    ))
}

#[cfg(target_os = "linux")]
fn nonzero_u8(value: u8, label: &str) -> Result<NonZeroU8, Error> {
    NonZeroU8::new(value).ok_or_else(|| {
        Error::Encoding(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{label} is zero"),
        ))
    })
}
