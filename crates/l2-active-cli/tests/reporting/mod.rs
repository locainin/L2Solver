use std::{error::Error as StdError, io, sync::atomic::AtomicBool, time::Duration};

use l2_active::{Limits, stp::StpMonitor};
use serde_json::{Value, json};

use super::{self as report_common, Evidence, SendMode};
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

#[path = "listen.rs"]
mod listen;
#[path = "text.rs"]
mod text;
