use std::{
    collections::VecDeque,
    error::Error as StdError,
    io,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_active::{ActiveLink, Limits, PreSendUsage, ReceiveEvent};
use l2_capture::{
    CaptureMetadata, CapturedFrame, Direction, FcsStatus, InterfaceId, LinuxInterfaceIdentity,
};
use l2_onpath::MacAddress;

use super::{
    ActiveOutcome, BROADCAST_MAC, CanaryExpectation, CanaryMonitor, CanaryTx, HelperStage,
    PreflightStop, SetupStop, classify_discovery_error, classify_open_error, evaluate_outcome,
    fresh_canary,
};

struct MockLink {
    interface: LinuxInterfaceIdentity,
    events: VecDeque<ReceiveEvent>,
    loss: Option<u64>,
    backlog: Option<bool>,
}

impl MockLink {
    fn new(events: impl IntoIterator<Item = ReceiveEvent>) -> Result<Self, Box<dyn StdError>> {
        Ok(Self {
            interface: LinuxInterfaceIdentity::new(1, 2, 3, 4, 5)?,
            events: events.into_iter().collect(),
            loss: Some(0),
            backlog: Some(false),
        })
    }
}

impl ActiveLink for MockLink {
    fn interface(&self) -> LinuxInterfaceIdentity {
        self.interface
    }

    fn send(
        &mut self,
        _frame: &[u8],
        _deadline: Instant,
        _cancelled: &AtomicBool,
    ) -> io::Result<()> {
        Ok(())
    }

    fn receive(
        &mut self,
        _deadline: Instant,
        _cancelled: &AtomicBool,
        _max_bytes: usize,
    ) -> io::Result<ReceiveEvent> {
        Ok(self.events.pop_front().unwrap_or(ReceiveEvent::TimedOut))
    }

    fn capture_loss(&mut self) -> io::Result<Option<u64>> {
        Ok(self.loss)
    }

    fn capture_backlog(&mut self) -> io::Result<Option<bool>> {
        Ok(self.backlog)
    }

    fn pre_send_usage(&mut self) -> io::Result<Option<PreSendUsage>> {
        Ok(Some(PreSendUsage::new(0, 0)))
    }
}

fn frame_with_original_len(
    bytes: Vec<u8>,
    original_len: u32,
    interface: LinuxInterfaceIdentity,
) -> Result<CapturedFrame, Box<dyn StdError>> {
    let metadata = CaptureMetadata::new(
        InterfaceId {
            section: 0,
            index: 5,
        },
        original_len,
        None,
        None,
        Direction::Inbound,
        None,
        FcsStatus::Absent,
    )
    .with_linux_interface(interface);
    Ok(CapturedFrame::new(bytes, metadata)?)
}

fn assess(
    tx_summary: &l2_active::RunSummary,
    monitor: &CanaryMonitor,
    key: &l2_canary::SessionKey,
    rx: &mut MockLink,
    deadline: Instant,
) -> Result<ActiveOutcome, Box<dyn StdError>> {
    let cancelled = AtomicBool::new(false);
    let report = monitor.collect_until(rx, key, &cancelled, deadline)?;
    Ok(evaluate_outcome(
        CanaryExpectation::Isolated,
        tx_summary,
        None,
        &report,
        None,
        &cancelled,
        deadline,
    ))
}

#[test]
fn incomplete_receive_window_never_declares_canary_isolation() -> Result<(), Box<dyn StdError>> {
    let (canary, key) = fresh_canary()?;
    let src_mac = MacAddress::new([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])?;
    let rx_mac = MacAddress::new([0x02, 0x66, 0x77, 0x88, 0x99, 0xaa])?;
    let limits = Limits::new(Duration::from_secs(2), 16, 4096)?;
    let tx = CanaryTx::new(src_mac, BROADCAST_MAC, &canary, &key, limits)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let tx_summary = tx.send_until(&mut MockLink::new([])?, &AtomicBool::new(false), deadline)?;
    let monitor = CanaryMonitor::new(rx_mac, &canary, limits);
    let frame_len = u32::try_from(tx.frame().len())?;

    // Complete, loss-free empty receive window certifies isolation
    assert_eq!(
        assess(
            &tx_summary,
            &monitor,
            &key,
            &mut MockLink::new([ReceiveEvent::TimedOut])?,
            deadline
        )?,
        ActiveOutcome::Completed
    );

    // Truncated incoming frame prevents certifying isolation
    let mut truncated_rx = MockLink::new([])?;
    let truncated = frame_with_original_len(vec![0_u8; 32], frame_len, truncated_rx.interface)?;
    truncated_rx
        .events
        .extend([ReceiveEvent::Frame(truncated), ReceiveEvent::TimedOut]);
    assert_eq!(
        assess(&tx_summary, &monitor, &key, &mut truncated_rx, deadline)?,
        ActiveOutcome::Incomplete
    );

    // Capture loss and InterfaceDown both prevent certifying isolation
    let mut lossy_rx = MockLink::new([ReceiveEvent::TimedOut])?;
    lossy_rx.loss = Some(1);
    assert_eq!(
        assess(&tx_summary, &monitor, &key, &mut lossy_rx, deadline)?,
        ActiveOutcome::Incomplete
    );
    assert_eq!(
        assess(
            &tx_summary,
            &monitor,
            &key,
            &mut MockLink::new([ReceiveEvent::InterfaceDown])?,
            deadline
        )?,
        ActiveOutcome::Incomplete
    );

    // Verified canary arrival still reports isolation breach even on early stop
    let mut arrival_rx = MockLink::new([])?;
    let arrived = frame_with_original_len(tx.frame().to_vec(), frame_len, arrival_rx.interface)?;
    arrival_rx.events.push_back(ReceiveEvent::Frame(arrived));
    assert_eq!(
        assess(&tx_summary, &monitor, &key, &mut arrival_rx, deadline)?,
        ActiveOutcome::Findings
    );
    Ok(())
}

#[test]
fn setup_interruption_maps_to_cancelled_only_when_flag_is_set() {
    let cancelled = AtomicBool::new(true);
    assert!(matches!(
        classify_discovery_error(io::Error::from(io::ErrorKind::Interrupted), &cancelled),
        SetupStop::Preflight(PreflightStop::Cancelled, HelperStage::NotStarted)
    ));
    assert!(matches!(
        classify_open_error(io::Error::from(io::ErrorKind::Interrupted), &cancelled),
        SetupStop::Preflight(PreflightStop::Cancelled, HelperStage::Opening)
    ));

    let running = AtomicBool::new(false);
    assert!(matches!(
        classify_discovery_error(io::Error::from(io::ErrorKind::Interrupted), &running),
        SetupStop::Error(_)
    ));
    assert!(matches!(
        classify_open_error(io::Error::from(io::ErrorKind::Interrupted), &running),
        SetupStop::Error(_)
    ));
}
