//! Prepare shared helper selection and bounded collection limits

#[cfg(test)]
#[path = "../tests/cli/session_options.rs"]
mod tests;

use std::{
    env, io,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use l2_active::{Limits, RunSummary, StopReason};

use super::{Error, SessionArgs};

pub fn start(options: &SessionArgs) -> Result<(Limits, Instant), Error> {
    let limits = Limits::new(
        Duration::from_millis(options.timeout_ms),
        options.max_received_packets,
        options.max_received_bytes,
    )
    .map_err(Error::Plan)?;
    // Start once before discovery and keep the requested limits intact for reporting
    let deadline = Instant::now()
        .checked_add(limits.timeout())
        .ok_or(Error::Run(l2_active::RunError::DeadlineOverflow))?;
    Ok((limits, deadline))
}

pub fn helper(path: Option<&Path>) -> Result<PathBuf, Error> {
    match path {
        Some(path) => Ok(path.to_path_buf()),
        None => Ok(env::current_exe()
            .map_err(Error::Helper)?
            .with_file_name("l2solver-active-helper")),
    }
}

pub fn finish<T>(
    result: Result<T, l2_active::RunError>,
    close: io::Result<()>,
) -> Result<(T, Option<io::Error>), Error> {
    match (result, close) {
        // Keep collected evidence even when the helper cannot confirm close
        (Ok(report), close) => Ok((report, close.err())),
        (Err(preparation), Ok(())) => Err(Error::Run(preparation)),
        (Err(preparation), Err(close)) => Err(Error::Cleanup { preparation, close }),
    }
}

pub fn remaining_limits(
    limits: Limits,
    deadline: Instant,
    used_packets: u32,
    used_bytes: u64,
) -> Result<Option<Limits>, Error> {
    let remaining_time = deadline.saturating_duration_since(Instant::now());
    let remaining_packets = limits.max_received_packets().saturating_sub(used_packets);
    let remaining_bytes = limits.max_received_bytes().saturating_sub(used_bytes);
    if remaining_time.is_zero() || remaining_packets == 0 || remaining_bytes == 0 {
        return Ok(None);
    }
    let millis = u64::try_from(remaining_time.as_millis())
        .unwrap_or(u64::MAX)
        .max(1);
    let timeout = Duration::from_millis(millis).min(limits.timeout());
    Limits::new(timeout, remaining_packets, remaining_bytes)
        .map(Some)
        .map_err(Error::Plan)
}

pub fn open_consented<P: l2_active_linux::ExtendedPlan>(
    helper: &Path,
    interface: &l2_active_linux::InterfaceSelector,
    info: &l2_active_linux::InterfaceInfo,
    plan: &P,
    consent: (bool, bool),
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<l2_active_linux::HelperLink> {
    l2_active_linux::HelperLink::open_extended(
        helper,
        interface,
        info,
        plan,
        Some(l2_active_linux::ActiveAssessmentAcknowledgement::new(
            consent.0, consent.1,
        )?),
        deadline,
        cancelled,
    )
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum PhaseKind {
    Send,
    Receive,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum PairIdentityCheck {
    DistinctInterface,
    DistinctInterfaceAndMac,
}

pub fn select_link_local_source(
    info: &l2_active_linux::InterfaceInfo,
    requested: Option<std::net::Ipv6Addr>,
    subject: &str,
) -> Result<std::net::Ipv6Addr, Error> {
    if let Some(source) = requested {
        if source.is_unicast_link_local() && info.has_ipv6_address(source) {
            return Ok(source);
        }
        return Err(Error::Scope(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{subject} source must be an assigned link-local IPv6 address"),
        )));
    }
    let mut sources = info
        .ipv6_assignments()
        .iter()
        .map(|assignment| assignment.address())
        .filter(std::net::Ipv6Addr::is_unicast_link_local);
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

pub fn validate_distinct_physical_pair(
    first: &l2_active_linux::InterfaceInfo,
    second: &l2_active_linux::InterfaceInfo,
    identity_check: PairIdentityCheck,
    subject: &str,
) -> Result<(), Error> {
    let same_mac =
        identity_check == PairIdentityCheck::DistinctInterfaceAndMac && first.mac() == second.mac();
    if first.identity() == second.identity() || same_mac {
        return Err(Error::Scope(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{subject} selectors must resolve to distinct Ethernet interfaces"),
        )));
    }
    if first.vlan().is_some() || second.vlan().is_some() {
        return Err(Error::Scope(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("{subject} requires physical non-VLAN interfaces"),
        )));
    }
    Ok(())
}

/// Cumulative packet, byte, capture-loss, and error accounting across multi-phase sessions
#[derive(Clone, Debug)]
pub struct PhaseTotals {
    pub send_attempted: bool,
    pub sent_packets: u32,
    pub sent_bytes: u64,
    pub received_packets: u32,
    pub received_bytes: u64,
    pub outbound_packets: u32,
    pub truncated_packets: u32,
    pub unscoped_packets: u32,
    pub capture_loss: Option<u64>,
    pub final_backlog: Option<bool>,
    pub rejected: u32,
    pub phase_errors: u32,
    pub cleanup_errors: u32,
    pub cancelled: bool,
}

impl PhaseTotals {
    pub fn new(cancelled: &AtomicBool) -> Self {
        Self {
            send_attempted: false,
            sent_packets: 0,
            sent_bytes: 0,
            received_packets: 0,
            received_bytes: 0,
            outbound_packets: 0,
            truncated_packets: 0,
            unscoped_packets: 0,
            capture_loss: Some(0),
            final_backlog: Some(false),
            rejected: 0,
            phase_errors: 0,
            cleanup_errors: 0,
            cancelled: cancelled.load(Ordering::Acquire),
        }
    }

    pub fn remaining_limits(
        &self,
        limits: Limits,
        deadline: Instant,
    ) -> Result<Option<Limits>, Error> {
        remaining_limits(limits, deadline, self.received_packets, self.received_bytes)
    }

    pub fn record_close(&mut self, close: io::Result<()>) {
        self.record_close_error(close.err().as_ref());
    }

    pub fn record_close_error(&mut self, close_error: Option<&io::Error>) {
        self.cleanup_errors = self
            .cleanup_errors
            .saturating_add(u32::from(close_error.is_some()));
    }

    pub fn record(&mut self, summary: &RunSummary, phase: PhaseKind) {
        self.send_attempted |= summary.send_attempted();
        self.sent_packets = self.sent_packets.saturating_add(summary.sent_packets());
        self.sent_bytes = self.sent_bytes.saturating_add(summary.sent_bytes());
        self.received_packets = self
            .received_packets
            .saturating_add(summary.received_packets());
        self.received_bytes = self.received_bytes.saturating_add(summary.received_bytes());
        if let Some(usage) = summary.pre_send_usage() {
            self.received_packets = self.received_packets.saturating_add(usage.packets());
            self.received_bytes = self.received_bytes.saturating_add(usage.bytes());
        }
        self.outbound_packets = self
            .outbound_packets
            .saturating_add(summary.outbound_packets());
        self.truncated_packets = self
            .truncated_packets
            .saturating_add(summary.truncated_packets());
        self.unscoped_packets = self
            .unscoped_packets
            .saturating_add(summary.unscoped_packets());
        self.cancelled |= summary.stop_reason() == StopReason::Cancelled;

        let mut degraded = crate::report_common::has_errors(summary)
            || summary.total_received_packets().is_none()
            || summary.total_received_bytes().is_none();
        match phase {
            PhaseKind::Send => {
                degraded |= summary.sent_packets() != 1
                    || !matches!(
                        summary.stop_reason(),
                        StopReason::Deadline | StopReason::Cancelled
                    );
            }
            PhaseKind::Receive => {
                self.capture_loss = match (self.capture_loss, summary.capture_loss()) {
                    (Some(total), Some(value)) => Some(total.saturating_add(value)),
                    _ => None,
                };
                self.final_backlog = match (self.final_backlog, summary.capture_backlog()) {
                    (Some(existing), Some(current)) => Some(existing || current),
                    _ => None,
                };
                degraded |= summary.capture_loss() != Some(0)
                    || summary.capture_backlog() != Some(false)
                    || summary.truncated_packets() != 0
                    || summary.unscoped_packets() != 0
                    || !matches!(
                        summary.stop_reason(),
                        StopReason::ObservationLimit | StopReason::Deadline | StopReason::Cancelled
                    );
            }
        }
        self.phase_errors = self.phase_errors.saturating_add(u32::from(degraded));
    }
}
