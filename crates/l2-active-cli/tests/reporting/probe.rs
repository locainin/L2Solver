use std::{error::Error as StdError, io, sync::atomic::AtomicBool, time::Duration};

use l2_active::{Limits, stp::StpMonitor};
use serde_json::{Value, json};

use super::super::{self as report_common, Evidence, SendMode};
use crate::{ActiveOutcome, mock_link::MockLink};

fn silent_stp(
    loss: Option<u64>,
    backlog: Option<bool>,
    cancelled: bool,
) -> Result<(Limits, l2_active::stp::StpReport), Box<dyn StdError>> {
    let limits = Limits::new(Duration::from_millis(20), 8, 1024)?;
    let mut link = MockLink::listen([])?;
    link.loss = loss;
    link.backlog = backlog;
    let report = StpMonitor::new(limits).run(&mut link, &AtomicBool::new(cancelled))?;
    Ok((limits, report))
}

#[test]
fn sampled_vlan_change_is_distinguished_in_quality_diagnostics() -> Result<(), Box<dyn StdError>> {
    let error = io::Error::new(
        io::ErrorKind::InvalidData,
        l2_active_linux::VlanScopeChanged,
    );
    let value = serde_json::to_value(report_common::diagnostic(&error))?;
    assert_eq!(value.get("code"), Some(&json!("scope_changed")));
    let generic = io::Error::new(io::ErrorKind::InvalidData, "invalid metadata");
    let value = serde_json::to_value(report_common::diagnostic(&generic))?;
    assert_eq!(value.get("code"), Some(&json!("io_error")));
    Ok(())
}

#[test]
fn collection_quality_never_turns_missing_evidence_into_success() -> Result<(), Box<dyn StdError>> {
    let (_, report) = silent_stp(Some(0), Some(false), false)?;
    for (mode, evidence, expected) in [
        (
            SendMode::Listen,
            Evidence::Inconclusive,
            ActiveOutcome::Incomplete,
        ),
        (
            SendMode::Listen,
            Evidence::Observed,
            ActiveOutcome::Completed,
        ),
        (
            SendMode::Single,
            Evidence::Observed,
            ActiveOutcome::Incomplete,
        ),
    ] {
        assert_eq!(
            report_common::outcome(report.summary(), mode, evidence, None),
            expected
        );
    }
    Ok(())
}

#[test]
fn unknown_quality_and_failed_cleanup_preserve_incomplete_outcome() -> Result<(), Box<dyn StdError>>
{
    for (loss, backlog) in [
        (None, Some(false)),
        (Some(1), Some(false)),
        (Some(0), None),
        (Some(0), Some(true)),
    ] {
        let (_, report) = silent_stp(loss, backlog, false)?;
        assert_eq!(
            report_common::outcome(report.summary(), SendMode::Listen, Evidence::Findings, None),
            ActiveOutcome::Incomplete
        );
    }
    let (_, report) = silent_stp(Some(0), Some(false), false)?;
    let error = io::Error::other("helper close failed");
    assert_eq!(
        report_common::outcome(
            report.summary(),
            SendMode::Listen,
            Evidence::Observed,
            Some(&error)
        ),
        ActiveOutcome::Incomplete
    );
    Ok(())
}

#[test]
fn cancellation_remains_cancelled_even_when_findings_exist() -> Result<(), Box<dyn StdError>> {
    let (_, report) = silent_stp(Some(0), Some(false), true)?;
    assert_eq!(
        report_common::outcome(report.summary(), SendMode::Listen, Evidence::Findings, None),
        ActiveOutcome::Cancelled
    );
    Ok(())
}

#[test]
fn structured_quality_reports_unknown_loss_and_exact_retained_bytes()
-> Result<(), Box<dyn StdError>> {
    let (limits, report) = silent_stp(None, Some(false), false)?;
    let selector = l2_active_linux::InterfaceSelector::new("test0")?;
    let value = json!({
        "quality": report_common::QualityView::new(report.summary(), None),
        "scope": crate::interface_view::InterfaceView::new(selector.name(), report.summary().interface(), None),
        "limits": report_common::LimitsView::new(limits),
        "completion": report_common::completion_name(ActiveOutcome::Incomplete),
        "frame_hex": report_common::frame_hex(&[0, 0x0f, 0x80, 0xff])?,
    });
    for (pointer, expected) in [
        ("/quality/rx/capture_loss", Value::Null),
        ("/quality/capture_scope", json!("inbound_fixed_profile")),
        ("/quality/tx/attempted", json!(false)),
        ("/scope/ifindex", json!(5)),
        ("/limits/requested_timeout_ms", json!(20)),
        ("/frame_hex", json!("000f80ff")),
    ] {
        assert_eq!(value.pointer(pointer), Some(&expected), "{pointer}");
    }
    let error = io::Error::other("failure\u{1b}[31m");
    let mut output = Vec::new();
    report_common::write_text_quality(report.summary(), Some(&error), &mut output)?;
    let text = String::from_utf8(output)?;
    assert!(text.contains("capture loss: unavailable"));
    assert!(text.contains("Helper cleanup: unconfirmed"));
    assert!(!text.contains('\u{1b}'));
    Ok(())
}

#[test]
fn quality_codes_only_redacts_all_diagnostic_messages_and_cleanup() -> Result<(), Box<dyn StdError>>
{
    let limits = Limits::new(Duration::from_millis(20), 8, 1024)?;
    let mut link = MockLink::listen([])?;
    link.receive_error = Some(|| io::Error::new(io::ErrorKind::PermissionDenied, "SECRET-TX"));
    link.loss_error = Some(|| io::Error::new(io::ErrorKind::NotFound, "SECRET-LOSS"));
    link.backlog_error = Some(|| io::Error::new(io::ErrorKind::TimedOut, "SECRET-BACKLOG"));
    link.pre_send = None;
    let report = StpMonitor::new(limits).run(&mut link, &AtomicBool::new(false))?;
    let close = io::Error::new(io::ErrorKind::Interrupted, "SECRET-CLOSE");

    let value = serde_json::to_value(report_common::QualityView::codes_only(
        report.summary(),
        Some(&close),
    ))?;
    let serialized = value.to_string();
    for secret in ["SECRET-TX", "SECRET-LOSS", "SECRET-BACKLOG", "SECRET-CLOSE"] {
        assert!(
            !serialized.contains(secret),
            "leaked {secret}: {serialized}"
        );
    }
    for (pointer, expected) in [
        ("/transport_error/code", json!("permission_denied")),
        ("/transport_error/message", json!("permission_denied")),
        ("/loss_error/code", json!("not_found")),
        ("/loss_error/message", json!("not_found")),
        ("/backlog_error/code", json!("timeout")),
        ("/backlog_error/message", json!("timeout")),
        ("/cleanup/confirmed", json!(false)),
        ("/cleanup/error", json!("cancelled")),
    ] {
        assert_eq!(value.pointer(pointer), Some(&expected), "{pointer}");
    }
    Ok(())
}

#[test]
fn send_modes_cover_burst_interface_down_and_truncation() -> Result<(), Box<dyn StdError>> {
    let limits = Limits::new(Duration::from_millis(20), 8, 1024)?;
    let probe = l2_active::ArpProbe::new(
        l2_onpath::MacAddress::new([2, 0, 0, 0, 0, 1])?,
        std::net::Ipv4Addr::new(192, 0, 2, 10),
        std::net::Ipv4Addr::new(192, 0, 2, 20),
        None,
        limits,
    )?;

    // InterfaceDown after accepted send satisfies BurstOrInterfaceDown(3) but not Burst(3)
    let mut down_link = MockLink::new([l2_active::ReceiveEvent::InterfaceDown])?;
    let down_report = probe.run(&mut down_link, &AtomicBool::new(false))?;
    assert!(report_common::complete(
        down_report.summary(),
        SendMode::BurstOrInterfaceDown(3),
        None
    ));
    assert!(!report_common::complete(
        down_report.summary(),
        SendMode::Burst(3),
        None
    ));

    // InterfaceDown with zero accepted sends fails BurstOrInterfaceDown
    let mut unsent_down = MockLink::new([l2_active::ReceiveEvent::InterfaceDown])?;
    unsent_down.send_error = Some(|| io::Error::from(io::ErrorKind::BrokenPipe));
    let unsent_report = probe.run(&mut unsent_down, &AtomicBool::new(false))?;
    assert!(!report_common::complete(
        unsent_report.summary(),
        SendMode::BurstOrInterfaceDown(1),
        None
    ));
    assert_eq!(
        report_common::acceptance(unsent_report.summary()),
        "unconfirmed"
    );

    // Truncated packet breaks completeness even when capture loss and backlog are clean
    let truncated_meta = l2_capture::CaptureMetadata::new(
        l2_capture::InterfaceId {
            section: 0,
            index: 5,
        },
        128,
        None,
        None,
        l2_capture::Direction::Inbound,
        None,
        l2_capture::FcsStatus::Absent,
    )
    .with_linux_interface(crate::test_support::identity()?);
    let truncated_frame = l2_capture::CapturedFrame::new(vec![0_u8; 60], truncated_meta)?;
    let mut trunc_link = MockLink::new([l2_active::ReceiveEvent::Frame(truncated_frame)])?;
    let trunc_report = probe.run(&mut trunc_link, &AtomicBool::new(false))?;
    assert!(!report_common::complete(
        trunc_report.summary(),
        SendMode::Single,
        None
    ));
    Ok(())
}

#[test]
fn report_common_labels_cover_neighbor_and_stop_reason_variants() {
    assert_eq!(report_common::expected_match_label(Some(true)), "yes");
    assert_eq!(report_common::expected_match_label(Some(false)), "no");
    assert_eq!(report_common::expected_match_label(None), "not specified");

    assert_eq!(
        report_common::neighbor_evidence(l2_active::NeighborStatus::Inconclusive, true),
        Evidence::Inconclusive
    );
    assert_eq!(
        report_common::neighbor_evidence(l2_active::NeighborStatus::UnexpectedIdentity, false),
        Evidence::Findings
    );
    assert_eq!(
        report_common::neighbor_evidence(l2_active::NeighborStatus::Observed, true),
        Evidence::Findings
    );
    assert_eq!(
        report_common::neighbor_evidence(l2_active::NeighborStatus::Observed, false),
        Evidence::Observed
    );
    assert_eq!(
        report_common::neighbor_status_name(l2_active::NeighborStatus::Observed),
        "observed"
    );
    assert_eq!(
        report_common::neighbor_status_name(l2_active::NeighborStatus::UnexpectedIdentity),
        "unexpected_identity"
    );
    assert_eq!(
        report_common::neighbor_status_name(l2_active::NeighborStatus::Inconclusive),
        "inconclusive"
    );

    for (reason, expected) in [
        (l2_active::StopReason::Deadline, "deadline"),
        (l2_active::StopReason::BackendDeadline, "backend_deadline"),
        (l2_active::StopReason::Cancelled, "cancelled"),
        (l2_active::StopReason::InterfaceDown, "interface_down"),
        (l2_active::StopReason::PacketLimit, "packet_limit"),
        (l2_active::StopReason::ByteLimit, "byte_limit"),
        (l2_active::StopReason::ObservationLimit, "observation_limit"),
        (l2_active::StopReason::TransportError, "transport_error"),
        (l2_active::StopReason::BackendViolation, "backend_violation"),
        (
            l2_active::StopReason::AccountingUnavailable,
            "accounting_unavailable",
        ),
    ] {
        assert_eq!(report_common::stop_name(reason), expected);
    }
}
