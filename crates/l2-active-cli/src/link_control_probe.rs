//! Execute bounded typed link aggregation and integrity assessments

#[cfg(target_os = "linux")]
use std::{
    io,
    num::{NonZeroU8, NonZeroU32},
    time::Duration,
};
use std::{io::Write, sync::atomic::AtomicBool};

use crate::{
    ActiveOutcome, Error, LacpArgs, OutputFormat, PagpArgs, UdldArgs,
    runner::{InterfaceProbe, run_interface_probe},
};
#[cfg(target_os = "linux")]
use crate::{preflight::require_acknowledgements, session_options::open_consented};

pub fn run_lacp(
    options: &LacpArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&LacpRunner(options), format, cancelled, output)
}

pub fn run_pagp(
    options: &PagpArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&PagpRunner(options), format, cancelled, output)
}

pub fn run_udld(
    options: &UdldArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&UdldRunner(options), format, cancelled, output)
}

struct LacpRunner<'a>(&'a LacpArgs);

impl InterfaceProbe for LacpRunner<'_> {
    fn operation(&self) -> &'static str {
        "lacp_assess"
    }

    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }

    #[cfg(target_os = "linux")]
    type Plan = l2_active::lacp::LacpProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::lacp::LacpReport;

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
            self.0.allow_lacp_advertisement,
            self.0.dedicated_interface,
            "LACP assessment",
        )?;
        let source = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let actor = l2_active::lacp::LacpParticipant::new(
            self.0.actor_system_priority,
            self.0.actor_system.unwrap_or(source),
            self.0.actor_key,
            self.0.actor_port_priority,
            self.0.actor_port,
            lacp_state(self.0.actor_state),
        )
        .map_err(Error::encoding)?;
        let partner = l2_active::lacp::LacpParticipant::new(
            self.0.partner_system_priority,
            self.0.partner_system,
            self.0.partner_key,
            self.0.partner_port_priority,
            self.0.partner_port,
            lacp_state(self.0.partner_state),
        )
        .map_err(Error::encoding)?;
        l2_active::lacp::LacpProbe::new(
            source,
            actor,
            partner,
            self.0.collector_max_delay,
            nonzero_u8(self.0.sends, "LACP send count")?,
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
            (self.0.allow_lacp_advertisement, self.0.dedicated_interface),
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
        crate::link_control_output::write_lacp(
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

struct PagpRunner<'a>(&'a PagpArgs);

impl InterfaceProbe for PagpRunner<'_> {
    fn operation(&self) -> &'static str {
        "pagp_assess"
    }

    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }

    #[cfg(target_os = "linux")]
    type Plan = l2_active::pagp::PagpProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::pagp::PagpReport;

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
            self.0.allow_pagp_advertisement,
            self.0.dedicated_interface,
            "PAgP assessment",
        )?;
        let source = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let local = l2_active::pagp::PagpParticipant::new(
            self.0.local_device.unwrap_or(source),
            self.0.local_learn,
            self.0.local_port_priority,
            self.0.local_port_ifindex,
            self.0.local_group_capability,
            self.0.local_group_ifindex,
        )
        .map_err(Error::encoding)?;
        let partner = self
            .0
            .partner_device
            .map(|device| {
                l2_active::pagp::PagpParticipant::new(
                    device,
                    self.0.partner_learn,
                    self.0.partner_port_priority,
                    self.0.partner_port_ifindex,
                    self.0.partner_group_capability,
                    self.0.partner_group_ifindex,
                )
            })
            .transpose()
            .map_err(Error::encoding)?;
        l2_active::pagp::PagpProbe::new(
            source,
            l2_active::pagp::PagpFlags::new(
                self.0.slow_hello,
                self.0.auto_mode,
                self.0.consistent_state,
            ),
            local,
            partner,
            self.0.partner_count,
            nonzero_u8(self.0.sends, "PAgP send count")?,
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
            (self.0.allow_pagp_advertisement, self.0.dedicated_interface),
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
        crate::link_control_output::write_pagp(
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

struct UdldRunner<'a>(&'a UdldArgs);

impl InterfaceProbe for UdldRunner<'_> {
    fn operation(&self) -> &'static str {
        "udld_assess"
    }

    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }

    #[cfg(target_os = "linux")]
    type Plan = l2_active::udld::UdldProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::udld::UdldReport;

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
            self.0.allow_udld_advertisement,
            self.0.dedicated_interface,
            "UDLD assessment",
        )?;
        let source = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let local =
            l2_active::udld::UdldIdentity::new(self.0.device.as_bytes(), self.0.port.as_bytes())
                .map_err(Error::encoding)?;
        let echo_peer = match (&self.0.echo_device, &self.0.echo_port) {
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
            self.0.opcode,
            l2_active::udld::UdldFlags::new(self.0.recommended_timeout, self.0.resynchronize),
            local,
            self.0.device_name.as_bytes(),
            echo_peer,
            nonzero_u8(self.0.message_interval, "UDLD message interval")?,
            self.0
                .timeout_interval
                .map(|value| nonzero_u8(value, "UDLD timeout interval"))
                .transpose()?,
            NonZeroU32::new(self.0.initial_sequence).ok_or_else(|| {
                Error::Encoding(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UDLD sequence is zero",
                ))
            })?,
            nonzero_u8(self.0.sends, "UDLD send count")?,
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
            (self.0.allow_udld_advertisement, self.0.dedicated_interface),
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
        crate::link_control_output::write_udld(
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
fn nonzero_u8(value: u8, label: &str) -> Result<NonZeroU8, Error> {
    NonZeroU8::new(value).ok_or_else(|| {
        Error::Encoding(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{label} is zero"),
        ))
    })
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
