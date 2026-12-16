//! Prepare shared helper selection and bounded collection limits

#[cfg(test)]
#[path = "../tests/cli/session_options.rs"]
mod tests;

use std::{
    env, io,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use l2_active::Limits;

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
    cancelled: &std::sync::atomic::AtomicBool,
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
