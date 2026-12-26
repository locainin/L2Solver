use std::{io, net::Ipv4Addr, num::NonZeroU32, sync::atomic::AtomicBool, time::Duration};

use l2_active::{
    Limits,
    dhcp::{DhcpRogueServerProbe, DhcpServerFinalResponse, DhcpServerLease, DhcpServerScope},
};
use l2_active_linux::InterfaceSelector;
use l2_core::MacAddress;

use super::{ActiveOutcome, InterfaceView, write_server_json};

#[test]
fn cleanup_error_is_reported_on_last_existing_phase_when_terminal_phase_is_absent()
-> Result<(), Box<dyn std::error::Error>> {
    let limits = Limits::new(Duration::from_millis(20), 8, 4096)?;
    let scope = DhcpServerScope::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        Ipv4Addr::new(192, 0, 2, 1),
        MacAddress::new([2, 0, 0, 0, 0, 2])?,
        NonZeroU32::new(7).ok_or("zero transaction")?,
    )?;
    let lease = DhcpServerLease::new(
        Ipv4Addr::new(192, 0, 2, 50),
        Ipv4Addr::new(255, 255, 255, 0),
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(192, 0, 2, 53),
        3_600,
        1_800,
        "assessment.test",
    )?;
    let probe = DhcpRogueServerProbe::new(scope, lease, DhcpServerFinalResponse::Ack, limits)?;
    let mut link = crate::test_support::Link::new(Vec::new(), Some(0))?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert!(report.final_response().is_none());

    let close_error = io::Error::other("helper exited abnormally");
    let selector = InterfaceSelector::new("eth0")?;
    let interface = InterfaceView::new(selector.name(), report.discovery().interface(), None);
    let mut json_buf = Vec::new();
    write_server_json(
        &probe,
        &report,
        Some(&close_error),
        interface,
        ActiveOutcome::Incomplete,
        "inconclusive",
        &mut json_buf,
    )?;
    let value: serde_json::Value = serde_json::from_slice(&json_buf)?;
    assert_eq!(
        value
            .pointer("/phases/discovery/cleanup/confirmed")
            .and_then(serde_json::Value::as_bool),
        Some(false)
    );
    assert!(
        value
            .pointer("/phases/discovery/cleanup/error")
            .and_then(serde_json::Value::as_str)
            .is_some()
    );
    Ok(())
}

#[test]
fn server_json_escapes_bidi_and_c1_controls() -> Result<(), Box<dyn std::error::Error>> {
    let limits = Limits::new(Duration::from_millis(20), 8, 4096)?;
    let scope = DhcpServerScope::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        Ipv4Addr::new(192, 0, 2, 1),
        MacAddress::new([2, 0, 0, 0, 0, 2])?,
        NonZeroU32::new(7).ok_or("zero transaction")?,
    )?;
    let lease = DhcpServerLease::new(
        Ipv4Addr::new(192, 0, 2, 50),
        Ipv4Addr::new(255, 255, 255, 0),
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(192, 0, 2, 53),
        3_600,
        1_800,
        "assessment.test",
    )?;
    let probe = DhcpRogueServerProbe::new(scope, lease, DhcpServerFinalResponse::Ack, limits)?;
    let mut link = crate::test_support::Link::new(Vec::new(), Some(0))?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    let close_error = io::Error::other("dirty\u{202e}\u{0085}close");
    let selector = InterfaceSelector::new("eth0")?;
    let interface = InterfaceView::new(selector.name(), report.discovery().interface(), None);
    let mut json_buf = Vec::new();
    write_server_json(
        &probe,
        &report,
        Some(&close_error),
        interface,
        ActiveOutcome::Incomplete,
        "inconclusive",
        &mut json_buf,
    )?;
    let text = String::from_utf8(json_buf)?;
    assert!(!text.contains('\u{202e}'), "{text}");
    assert!(!text.contains('\u{0085}'), "{text}");
    assert!(text.contains("\\u202e"), "{text}");
    assert!(text.contains("\\u0085"), "{text}");
    Ok(())
}
