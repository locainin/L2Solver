use std::{
    error::Error,
    io,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use crate::{Limits, ReceiveEvent, StopReason};

mod support {
    use crate as l2_active;
    include!("../support/mod.rs");
}

fn limits(packets: u32, bytes: u64) -> Result<Limits, Box<dyn Error>> {
    Ok(Limits::new(Duration::from_millis(40), packets, bytes)?)
}

fn captured_with_vlan(
    bytes: Vec<u8>,
    vlan: l2_capture::VlanAuxData,
) -> Result<l2_capture::CapturedFrame, Box<dyn Error>> {
    let original_len = u32::try_from(bytes.len())?;
    let metadata = l2_capture::CaptureMetadata::new(
        l2_capture::InterfaceId {
            section: 0,
            index: 5,
        },
        original_len,
        None,
        None,
        l2_capture::Direction::Inbound,
        Some(vlan),
        l2_capture::FcsStatus::Absent,
    )
    .with_linux_interface(support::identity()?);
    Ok(l2_capture::CapturedFrame::new(bytes, metadata)?)
}

#[test]
fn listening_collects_actual_frames_without_send_or_presend_drain() -> Result<(), Box<dyn Error>> {
    let bytes = vec![7; 60];
    let frame = support::captured(bytes.clone(), Some(support::identity()?), 60)?;
    let mut link = support::Link::new(vec![ReceiveEvent::Frame(frame)], Some(0))?;
    link.send_error = Some(io::ErrorKind::PermissionDenied);
    link.pre_send_error = Some(io::ErrorKind::PermissionDenied);
    let mut captured = Vec::new();
    let summary = super::run_listen_until(
        &mut link,
        limits(4, 1024)?,
        &AtomicBool::new(false),
        Instant::now() + Duration::from_secs(1),
        |frame| {
            captured.push(frame.bytes().to_vec());
            false
        },
    )?;
    assert_eq!(captured, vec![bytes]);
    assert!(link.sent_deadline.is_none());
    assert!(!summary.send_attempted());
    assert_eq!(summary.sent_packets(), 0);
    assert_eq!(summary.total_received_packets(), Some(1));
    assert_eq!(summary.total_received_bytes(), Some(60));
    assert_eq!(summary.capture_loss(), Some(0));
    assert_eq!(summary.capture_backlog(), Some(false));
    assert!(summary.accounting_error().is_none());
    assert_eq!(summary.stop_reason(), StopReason::Deadline);
    Ok(())
}

#[test]
fn listen_receive_failure_keeps_totals_unknown_and_preserves_quality_errors()
-> Result<(), Box<dyn Error>> {
    let mut link = support::Link::new(Vec::new(), None)?;
    link.receive_error = Some(io::ErrorKind::BrokenPipe);
    link.loss_error = Some(io::ErrorKind::Unsupported);
    link.backlog_error = Some(io::ErrorKind::PermissionDenied);
    let summary = super::run_listen_until(
        &mut link,
        limits(4, 1024)?,
        &AtomicBool::new(false),
        Instant::now() + Duration::from_secs(1),
        |_| false,
    )?;
    assert_eq!(summary.stop_reason(), StopReason::TransportError);
    assert_eq!(summary.total_received_packets(), None);
    assert_eq!(summary.total_received_bytes(), None);
    assert_eq!(
        summary.transport_error().map(io::Error::kind),
        Some(io::ErrorKind::BrokenPipe)
    );
    assert_eq!(
        summary.loss_error().map(io::Error::kind),
        Some(io::ErrorKind::Unsupported)
    );
    assert_eq!(
        summary.backlog_error().map(io::Error::kind),
        Some(io::ErrorKind::PermissionDenied)
    );
    Ok(())
}

#[test]
fn expired_or_cancelled_listen_never_starts_collection() -> Result<(), Box<dyn Error>> {
    for (cancelled, expected) in [(false, StopReason::Deadline), (true, StopReason::Cancelled)] {
        let mut link = support::Link::new(Vec::new(), Some(0))?;
        let summary = super::run_listen_until(
            &mut link,
            limits(4, 1024)?,
            &AtomicBool::new(cancelled),
            Instant::now(),
            |_| false,
        )?;
        assert_eq!(summary.stop_reason(), expected);
        assert!(!summary.send_attempted());
        assert_eq!(summary.capture_loss(), None);
        assert_eq!(summary.capture_backlog(), None);
        assert_eq!(summary.total_received_packets(), Some(0));
    }
    Ok(())
}

#[test]
fn listening_charges_unrelated_frames_against_packet_limit() -> Result<(), Box<dyn Error>> {
    let outbound = support::captured_with_direction(
        vec![3; 60],
        Some(support::identity()?),
        60,
        l2_capture::Direction::Outbound,
    )?;
    let frame = support::captured(vec![4; 60], Some(support::identity()?), 60)?;
    let mut link = support::Link::new(
        vec![ReceiveEvent::Frame(outbound), ReceiveEvent::Frame(frame)],
        Some(0),
    )?;
    let mut accepted = 0;
    let summary = super::run_listen_until(
        &mut link,
        limits(1, 1024)?,
        &AtomicBool::new(false),
        Instant::now() + Duration::from_secs(1),
        |_| {
            accepted += 1;
            false
        },
    )?;
    assert_eq!(accepted, 0);
    assert_eq!(summary.outbound_packets(), 1);
    assert_eq!(summary.total_received_packets(), Some(1));
    assert_eq!(summary.stop_reason(), StopReason::PacketLimit);
    Ok(())
}

#[test]
fn double_tag_listener_admits_only_expected_auxiliary_vlan() -> Result<(), Box<dyn Error>> {
    let accepted = captured_with_vlan(
        vec![7; 60],
        l2_capture::VlanAuxData {
            tpid: 0x8100,
            tci: 20,
        },
    )?;
    let rejected = captured_with_vlan(
        vec![8; 60],
        l2_capture::VlanAuxData {
            tpid: 0x8100,
            tci: 30,
        },
    )?;
    let mut link = support::Link::new(
        vec![ReceiveEvent::Frame(rejected), ReceiveEvent::Frame(accepted)],
        Some(0),
    )?;
    let mut observed = 0;
    let summary = super::run_listen_double_tag_until(
        &mut link,
        limits(4, 1024)?,
        &AtomicBool::new(false),
        Instant::now() + Duration::from_secs(1),
        10,
        20,
        |_| {
            observed += 1;
            true
        },
    )?;
    assert_eq!(observed, 1);
    assert_eq!(summary.unscoped_packets(), 1);
    assert_eq!(summary.stop_reason(), StopReason::ObservationLimit);
    Ok(())
}

#[test]
fn typed_tag_listener_requires_matching_auxiliary_tpid_and_vlan() -> Result<(), Box<dyn Error>> {
    let wrong_tpid = captured_with_vlan(
        vec![8; 60],
        l2_capture::VlanAuxData {
            tpid: l2_core::TPID_8021Q,
            tci: 100,
        },
    )?;
    let service_tag = captured_with_vlan(
        vec![7; 60],
        l2_capture::VlanAuxData {
            tpid: l2_core::TPID_8021AD,
            tci: 100,
        },
    )?;
    let mut link = support::Link::new(
        vec![
            ReceiveEvent::Frame(wrong_tpid),
            ReceiveEvent::Frame(service_tag),
        ],
        Some(0),
    )?;
    let mut observed = 0;
    let summary = super::run_listen_tag_stack_until(
        &mut link,
        limits(4, 1024)?,
        &AtomicBool::new(false),
        Instant::now() + Duration::from_secs(1),
        l2_core::TPID_8021AD,
        100,
        l2_core::TPID_8021Q,
        37,
        |_| {
            observed += 1;
            true
        },
    )?;
    assert_eq!(observed, 1);
    assert_eq!(summary.unscoped_packets(), 1);
    assert_eq!(summary.stop_reason(), StopReason::ObservationLimit);
    Ok(())
}

#[test]
fn listening_enforces_byte_limit_backend_violation_and_terminal_events()
-> Result<(), Box<dyn Error>> {
    // ByteLimit reached cleanly after one 60-byte frame
    let frame = support::captured(vec![1; 60], Some(support::identity()?), 60)?;
    let mut link = support::Link::new(vec![ReceiveEvent::Frame(frame)], Some(0))?;
    let summary = super::run_listen_until(
        &mut link,
        limits(4, 60)?,
        &AtomicBool::new(false),
        Instant::now() + Duration::from_secs(1),
        |_| false,
    )?;
    assert_eq!(summary.stop_reason(), StopReason::ByteLimit);
    assert_eq!(summary.total_received_bytes(), Some(60));

    // Backend exceeding max_bytes triggers BackendViolation
    let oversized = support::captured(vec![2; 100], Some(support::identity()?), 100)?;
    let mut bad_link = support::Link::new(vec![ReceiveEvent::Frame(oversized)], Some(0))?;
    bad_link.ignore_receive_capacity = true;
    let violation = super::run_listen_until(
        &mut bad_link,
        limits(4, 60)?,
        &AtomicBool::new(false),
        Instant::now() + Duration::from_secs(1),
        |_| false,
    )?;
    assert_eq!(violation.stop_reason(), StopReason::BackendViolation);

    // Terminal ReceiveEvent variants map directly
    for (event, expected) in [
        (ReceiveEvent::InterfaceDown, StopReason::InterfaceDown),
        (ReceiveEvent::Cancelled, StopReason::Cancelled),
    ] {
        let mut term_link = support::Link::new(vec![event], Some(0))?;
        let term = super::run_listen_until(
            &mut term_link,
            limits(4, 1024)?,
            &AtomicBool::new(false),
            Instant::now() + Duration::from_secs(1),
            |_| false,
        )?;
        assert_eq!(term.stop_reason(), expected);
    }

    // Truncated, unknown-direction, and wrong-interface frames are counted and not delivered
    let truncated = support::captured(vec![3; 40], Some(support::identity()?), 60)?;
    let unknown_dir = support::captured_with_direction(
        vec![4; 60],
        Some(support::identity()?),
        60,
        l2_capture::Direction::Unknown,
    )?;
    let wrong_if = support::captured(
        vec![5; 60],
        Some(l2_capture::LinuxInterfaceIdentity::new(9, 9, 9, 9, 9)?),
        60,
    )?;
    let mut filter_link = support::Link::new(
        vec![
            ReceiveEvent::Frame(truncated),
            ReceiveEvent::Frame(unknown_dir),
            ReceiveEvent::Frame(wrong_if),
            ReceiveEvent::TimedOut,
        ],
        Some(0),
    )?;
    let mut delivered = 0_u32;
    let filtered = super::run_listen_until(
        &mut filter_link,
        limits(8, 1024)?,
        &AtomicBool::new(false),
        Instant::now() + Duration::from_secs(1),
        |_| {
            delivered += 1;
            false
        },
    )?;
    assert_eq!(delivered, 0);
    assert_eq!(filtered.truncated_packets(), 1);
    assert_eq!(filtered.unscoped_packets(), 2);

    // exhausted_listen records stop reason and quality without receiving
    let mut ex_link = support::Link::new(Vec::new(), Some(5))?;
    let ex = super::exhausted_listen(&mut ex_link, StopReason::PacketLimit);
    assert_eq!(ex.stop_reason(), StopReason::PacketLimit);
    assert_eq!(ex.capture_loss(), Some(5));
    Ok(())
}
