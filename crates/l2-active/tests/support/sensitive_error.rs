use std::{error::Error, fmt::Debug, io, sync::atomic::AtomicBool, time::Instant};

use l2_active::{ActiveLink, PreSendUsage, ReceiveEvent, RunSummary, StopReason};
use l2_capture::LinuxInterfaceIdentity;

pub const MARKER: &str = "UNTRUSTED-ERROR-PAYLOAD";

pub fn verify_redaction<R: Debug>(
    run: impl FnOnce(&mut SensitiveErrorLink) -> Result<R, Box<dyn Error>>,
    summary: impl FnOnce(&R) -> &RunSummary,
) -> Result<(), Box<dyn Error>> {
    let mut link = SensitiveErrorLink::new()?;
    let report = run(&mut link)?;
    let summary = summary(&report);
    assert_eq!(summary.stop_reason(), StopReason::TransportError);
    assert_eq!(
        summary.transport_error().map(ToString::to_string),
        Some(MARKER.to_owned())
    );
    assert!(!format!("{report:?}").contains(MARKER));
    Ok(())
}

pub struct SensitiveErrorLink {
    identity: LinuxInterfaceIdentity,
}

impl SensitiveErrorLink {
    pub fn new() -> Result<Self, Box<dyn Error>> {
        Ok(Self {
            identity: crate::support::identity()?,
        })
    }
}

impl ActiveLink for SensitiveErrorLink {
    fn interface(&self) -> LinuxInterfaceIdentity {
        self.identity
    }

    fn send(
        &mut self,
        _frame: &[u8],
        _deadline: Instant,
        _cancelled: &AtomicBool,
    ) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    }

    fn pre_send_usage(&mut self) -> io::Result<Option<PreSendUsage>> {
        Ok(Some(PreSendUsage::new(0, 0)))
    }

    fn receive(
        &mut self,
        _deadline: Instant,
        _cancelled: &AtomicBool,
        _max_bytes: usize,
    ) -> io::Result<ReceiveEvent> {
        Err(io::Error::other(MARKER))
    }

    fn capture_loss(&mut self) -> io::Result<Option<u64>> {
        Err(io::Error::other(MARKER))
    }

    fn capture_backlog(&mut self) -> io::Result<Option<bool>> {
        Err(io::Error::other(MARKER))
    }
}
