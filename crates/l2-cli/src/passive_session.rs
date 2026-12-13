//! One-shot frontends share a process-level termination handler
use l2_helper::CaptureClient;
use std::{
    error::Error,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

pub fn interrupted() -> bool {
    INTERRUPTED.load(Ordering::Acquire)
}

pub fn open(
    interface: &str,
    packets: u32,
    duration: Duration,
) -> Result<CaptureClient, Box<dyn Error>> {
    let link = CaptureClient::open_with_limits(interface, packets, duration)?;
    let stop = link.cancellation()?;
    // The signal thread can wake a blocked receive without locking the session.
    // Its owner then unwinds pending output and reaps the worker through Drop
    ctrlc::set_handler(move || {
        INTERRUPTED.store(true, Ordering::Release);
        stop.cancel();
    })?;
    Ok(link)
}
