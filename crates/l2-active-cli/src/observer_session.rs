//! Prepare a bounded receive-only observer before opening its helper

use std::{
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};

use l2_active::Limits;
use l2_active_linux::InterfaceInfo;

use super::{Error, ObserveArgs, preflight, session_options};

pub struct Prepared {
    pub info: InterfaceInfo,
    pub limits: Limits,
    pub deadline: Instant,
    pub helper: PathBuf,
}

pub fn prepare(options: &ObserveArgs, cancelled: &AtomicBool) -> Result<Prepared, Error> {
    if cancelled.load(Ordering::Acquire) {
        return Err(Error::Discovery(std::io::ErrorKind::Interrupted.into()));
    }
    let (limits, deadline) = session_options::start(&options.scope.session)?;
    let lookup = preflight::lookup_deadline(deadline)?;
    let info = l2_active_linux::discover_until(&options.scope.interface, lookup, cancelled)
        .map_err(Error::Discovery)?;
    if cancelled.load(Ordering::Acquire) {
        return Err(Error::Discovery(std::io::ErrorKind::Interrupted.into()));
    }
    let helper = session_options::helper(options.scope.session.helper.as_deref())?;
    Ok(Prepared {
        info,
        limits,
        deadline,
        helper,
    })
}
