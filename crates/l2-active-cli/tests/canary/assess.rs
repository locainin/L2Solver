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
use l2_core::MacAddress;

use super::{
    ActiveOutcome, BROADCAST_MAC, CanaryExpectation, CanaryMonitor, CanaryTx, Error, HelperStage,
    PreflightStop, SetupStop, classify_open_error, combine_cleanup_errors, evaluate_outcome,
    fresh_canary, validate_encapsulation_args,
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
        classify_open_error(io::Error::from(io::ErrorKind::Interrupted), &cancelled),
        SetupStop::Preflight(PreflightStop::Cancelled, HelperStage::Opening)
    ));

    let running = AtomicBool::new(false);
    assert!(matches!(
        classify_open_error(io::Error::from(io::ErrorKind::Interrupted), &running),
        SetupStop::Error(_)
    ));
}

#[test]
fn combine_cleanup_errors_never_swallows_tx_or_rx_close_failures() {
    assert!(matches!(
        combine_cleanup_errors(l2_active::RunError::Allocation, Ok(()), Ok(())),
        Error::Run(l2_active::RunError::Allocation)
    ));
    assert!(matches!(
        combine_cleanup_errors(
            l2_active::RunError::Allocation,
            Err(io::Error::other("tx close failed")),
            Ok(()),
        ),
        Error::Cleanup { .. }
    ));
    assert!(matches!(
        combine_cleanup_errors(
            l2_active::RunError::Allocation,
            Ok(()),
            Err(io::Error::other("rx close failed")),
        ),
        Error::Cleanup { .. }
    ));
    assert!(matches!(
        combine_cleanup_errors(
            l2_active::RunError::Allocation,
            Err(io::Error::other("tx close failed")),
            Err(io::Error::other("rx close failed")),
        ),
        Error::Cleanup { ref close, .. }
            if close.to_string().contains("TX close failed")
                && close.to_string().contains("RX close failed")
    ));
}

fn base_canary_args() -> Result<super::CanaryAssessArgs, Box<dyn StdError>> {
    Ok(super::CanaryAssessArgs {
        source_interface: l2_active_linux::InterfaceSelector::new("source0")?,
        receive_interface: l2_active_linux::InterfaceSelector::new("receive0")?,
        expect: CanaryExpectation::Isolated,
        unicast: false,
        vlan: None,
        allow_single_tag: false,
        outer_vlan: None,
        inner_vlan: None,
        allow_double_tag: false,
        dedicated_interface: false,
        session: crate::SessionArgs {
            helper: None,
            timeout_ms: 100,
            max_received_packets: 8,
            max_received_bytes: 4096,
        },
    })
}

#[test]
fn invalid_double_tag_arguments_fail_before_network_setup() -> Result<(), Box<dyn StdError>> {
    let mut base = base_canary_args()?;
    base.outer_vlan = Some(10);
    assert!(validate_encapsulation_args(&base).is_err());
    base.inner_vlan = Some(20);
    assert!(validate_encapsulation_args(&base).is_err());
    let mut equal = base;
    equal.allow_double_tag = true;
    equal.dedicated_interface = true;
    equal.inner_vlan = Some(10);
    assert!(validate_encapsulation_args(&equal).is_err());
    Ok(())
}

#[test]
fn single_tag_requires_acknowledgement_and_dedicated_interface() -> Result<(), Box<dyn StdError>> {
    let mut options = base_canary_args()?;
    options.vlan = Some(37);
    assert!(validate_encapsulation_args(&options).is_err());
    options.allow_single_tag = true;
    assert!(validate_encapsulation_args(&options).is_err());
    options.dedicated_interface = true;
    validate_encapsulation_args(&options)?;

    // Untracked/conflicting acknowledgement combinations fail closed
    let mut stray = base_canary_args()?;
    stray.dedicated_interface = true;
    assert!(validate_encapsulation_args(&stray).is_err());

    let mut mixed_single = base_canary_args()?;
    mixed_single.vlan = Some(37);
    mixed_single.allow_single_tag = true;
    mixed_single.allow_double_tag = true;
    mixed_single.dedicated_interface = true;
    assert!(validate_encapsulation_args(&mixed_single).is_err());

    let mut mixed_double = base_canary_args()?;
    mixed_double.outer_vlan = Some(10);
    mixed_double.inner_vlan = Some(20);
    mixed_double.allow_double_tag = true;
    mixed_double.allow_single_tag = true;
    mixed_double.dedicated_interface = true;
    assert!(validate_encapsulation_args(&mixed_double).is_err());
    Ok(())
}

#[test]
fn outcome_cleanup_cancellation() -> Result<(), Box<dyn StdError>> {
    let (canary, key) = fresh_canary()?;
    let src_mac = MacAddress::new([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])?;
    let rx_mac = MacAddress::new([0x02, 0x66, 0x77, 0x88, 0x99, 0xaa])?;
    let limits = Limits::new(Duration::from_secs(2), 16, 4096)?;
    let tx = CanaryTx::new(src_mac, BROADCAST_MAC, &canary, &key, limits)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let tx_summary = tx.send_until(&mut MockLink::new([])?, &AtomicBool::new(false), deadline)?;
    let monitor = CanaryMonitor::new(rx_mac, &canary, limits);
    let frame_len = u32::try_from(tx.frame().len())?;

    let empty_report = monitor.collect_until(
        &mut MockLink::new([ReceiveEvent::TimedOut])?,
        &key,
        &AtomicBool::new(false),
        deadline,
    )?;
    let mut arrived_rx = MockLink::new([])?;
    let frame = frame_with_original_len(tx.frame().to_vec(), frame_len, arrived_rx.interface)?;
    arrived_rx.events.push_back(ReceiveEvent::Frame(frame));
    let arrived_report =
        monitor.collect_until(&mut arrived_rx, &key, &AtomicBool::new(false), deadline)?;

    let running = AtomicBool::new(false);
    let cancelled = AtomicBool::new(true);
    let close_err = io::Error::other("close failed");

    assert_eq!(
        evaluate_outcome(
            CanaryExpectation::Reachable,
            &tx_summary,
            None,
            &arrived_report,
            None,
            &running,
        ),
        ActiveOutcome::Completed
    );
    assert_eq!(
        evaluate_outcome(
            CanaryExpectation::Reachable,
            &tx_summary,
            None,
            &empty_report,
            None,
            &running,
        ),
        ActiveOutcome::Findings
    );
    assert_eq!(
        evaluate_outcome(
            CanaryExpectation::Reachable,
            &tx_summary,
            Some(&close_err),
            &arrived_report,
            None,
            &running,
        ),
        ActiveOutcome::Incomplete
    );
    assert_eq!(
        evaluate_outcome(
            CanaryExpectation::Isolated,
            &tx_summary,
            None,
            &arrived_report,
            Some(&close_err),
            &running,
        ),
        ActiveOutcome::Incomplete
    );
    assert_eq!(
        evaluate_outcome(
            CanaryExpectation::Isolated,
            &tx_summary,
            None,
            &arrived_report,
            None,
            &cancelled,
        ),
        ActiveOutcome::Cancelled
    );
    Ok(())
}

fn double_tagged_arrival_fixture() -> Result<super::CanaryAssessmentResult, Box<dyn StdError>> {
    let (canary, key) = fresh_canary()?;
    let src_mac = MacAddress::new([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])?;
    let rx_mac = MacAddress::new([0x02, 0x66, 0x77, 0x88, 0x99, 0xaa])?;
    let limits = Limits::new(Duration::from_secs(2), 16, 4096)?;
    let tx = CanaryTx::new(src_mac, BROADCAST_MAC, &canary, &key, limits)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let tx_summary = tx.send_until(&mut MockLink::new([])?, &AtomicBool::new(false), deadline)?;
    let monitor = CanaryMonitor::new(rx_mac, &canary, limits);
    let mut arrived_rx = MockLink::new([])?;
    let frame = frame_with_original_len(
        tx.frame().to_vec(),
        u32::try_from(tx.frame().len())?,
        arrived_rx.interface,
    )?;
    arrived_rx.events.push_back(ReceiveEvent::Frame(frame));
    let rx_report =
        monitor.collect_until(&mut arrived_rx, &key, &AtomicBool::new(false), deadline)?;
    Ok(super::CanaryAssessmentResult {
        source_mac: src_mac,
        receive_mac: rx_mac,
        destination_mac: BROADCAST_MAC,
        encapsulation: super::CanaryEncapsulation::DoubleTagged {
            outer_vlan: 10,
            inner_vlan: 20,
        },
        run_id: canary.run_id(),
        tx_summary,
        tx_close_error: Some(io::Error::other("tx\u{1b}[31mclose")),
        rx_report,
        rx_close_error: Some(io::Error::other("rx\u{202e}close")),
    })
}

#[test]
fn canary_output_rendering() -> Result<(), Box<dyn StdError>> {
    let result = double_tagged_arrival_fixture()?;
    let lo_info = l2_active_linux::discover(&l2_active_linux::InterfaceSelector::new("lo")?)?;
    let mut options = base_canary_args()?;
    options.source_interface = l2_active_linux::InterfaceSelector::new("src\u{202e}0")?;
    options.receive_interface = l2_active_linux::InterfaceSelector::new("rx0")?;

    let mut text_buf = Vec::new();
    let outcome = crate::canary_output::write(
        &options,
        &lo_info,
        &lo_info,
        &result,
        ActiveOutcome::Incomplete,
        crate::OutputFormat::Text,
        &mut text_buf,
    )?;
    assert_eq!(outcome, ActiveOutcome::Incomplete);
    let text = String::from_utf8(text_buf)?;
    assert!(text.contains("Encapsulation: double-tagged  outer VLAN: 10  inner VLAN: 20"));
    assert!(text.contains("Verified canary arrival:"));
    assert!(text.contains("TX helper close error:"));
    assert!(text.contains("RX helper close error:"));
    assert!(!text.contains('\u{1b}') && !text.contains('\u{202e}'));

    let mut json_buf = Vec::new();
    crate::canary_output::write(
        &options,
        &lo_info,
        &lo_info,
        &result,
        ActiveOutcome::Findings,
        crate::OutputFormat::Json,
        &mut json_buf,
    )?;
    let raw = String::from_utf8(json_buf)?;
    assert!(!raw.contains('\u{1b}') && !raw.contains('\u{202e}'));
    let value: serde_json::Value = serde_json::from_str(&raw)?;
    assert_eq!(
        value.get("operation").and_then(serde_json::Value::as_str),
        Some("canary_double_tag_assess")
    );
    assert_eq!(
        value.get("status").and_then(serde_json::Value::as_str),
        Some("isolation_breach")
    );
    assert_eq!(
        value.get("outer_vlan").and_then(serde_json::Value::as_u64),
        Some(10)
    );
    assert_eq!(
        value.get("inner_vlan").and_then(serde_json::Value::as_u64),
        Some(20)
    );
    assert_eq!(
        value.get("arrived").and_then(serde_json::Value::as_bool),
        Some(true)
    );
    Ok(())
}
