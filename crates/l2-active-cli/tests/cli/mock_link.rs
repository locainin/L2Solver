use std::{collections::VecDeque, error::Error, io, sync::atomic::AtomicBool, time::Instant};

use l2_active::{ActiveLink, PreSendUsage, ReceiveEvent};
use l2_capture::{CapturedFrame, Direction, LinuxInterfaceIdentity};

use crate::test_support;

pub fn captured(bytes: &[u8]) -> Result<CapturedFrame, Box<dyn Error>> {
    test_support::captured(
        bytes.to_vec(),
        Some(test_support::identity()?),
        u32::try_from(bytes.len())?,
    )
}

pub fn captured_with_direction(
    bytes: &[u8],
    identity: LinuxInterfaceIdentity,
    direction: Direction,
) -> Result<CapturedFrame, Box<dyn Error>> {
    test_support::captured_with_direction(
        bytes.to_vec(),
        Some(identity),
        u32::try_from(bytes.len())?,
        direction,
    )
}

pub struct MockLink {
    pub identity: LinuxInterfaceIdentity,
    pub receive_only: bool,
    pub events: VecDeque<ReceiveEvent>,
    pub pre_send: Option<PreSendUsage>,
    pub send_error: Option<fn() -> io::Error>,
    pub receive_error: Option<fn() -> io::Error>,
    pub loss: Option<u64>,
    pub loss_error: Option<fn() -> io::Error>,
    pub backlog: Option<bool>,
    pub backlog_error: Option<fn() -> io::Error>,
}

impl MockLink {
    pub fn new(events: impl IntoIterator<Item = ReceiveEvent>) -> Result<Self, Box<dyn Error>> {
        Ok(Self {
            identity: test_support::identity()?,
            receive_only: false,
            events: events.into_iter().collect(),
            pre_send: Some(PreSendUsage::new(0, 0)),
            send_error: None,
            receive_error: None,
            loss: Some(0),
            loss_error: None,
            backlog: Some(false),
            backlog_error: None,
        })
    }

    pub fn listen(frames: impl IntoIterator<Item = CapturedFrame>) -> Result<Self, Box<dyn Error>> {
        let mut link = Self::new(frames.into_iter().map(ReceiveEvent::Frame))?;
        link.receive_only = true;
        link.pre_send = None;
        Ok(link)
    }
}

impl ActiveLink for MockLink {
    fn interface(&self) -> LinuxInterfaceIdentity {
        self.identity
    }

    fn send(
        &mut self,
        _frame: &[u8],
        _deadline: Instant,
        _cancelled: &AtomicBool,
    ) -> io::Result<()> {
        if self.receive_only {
            return Err(io::Error::other("receive-only monitor attempted to send"));
        }
        self.send_error.map_or(Ok(()), |error| Err(error()))
    }

    fn pre_send_usage(&mut self) -> io::Result<Option<PreSendUsage>> {
        if self.receive_only {
            return Err(io::Error::other(
                "receive-only monitor attempted a pre-send drain",
            ));
        }
        Ok(self.pre_send)
    }

    fn receive(
        &mut self,
        deadline: Instant,
        _cancelled: &AtomicBool,
        _max_bytes: usize,
    ) -> io::Result<ReceiveEvent> {
        if let Some(event) = self.events.pop_front() {
            return Ok(event);
        }
        if let Some(error) = self.receive_error {
            return Err(error());
        }
        std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
        Ok(ReceiveEvent::TimedOut)
    }

    fn capture_loss(&mut self) -> io::Result<Option<u64>> {
        self.loss_error.map_or(Ok(self.loss), |error| Err(error()))
    }

    fn capture_backlog(&mut self) -> io::Result<Option<bool>> {
        self.backlog_error
            .map_or(Ok(self.backlog), |error| Err(error()))
    }
}
