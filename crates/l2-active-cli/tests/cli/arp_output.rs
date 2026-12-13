use std::{error::Error as StdError, io, net::Ipv4Addr, sync::atomic::AtomicBool, time::Duration};

use l2_active::{ArpProbe, Limits, PreSendUsage, ReceiveEvent};
use l2_active_linux::InterfaceSelector;
use l2_capture::{CapturedFrame, Direction};
use l2_onpath::MacAddress;
use serde_json::{Value, json};

use super as output;
use crate::{
    ActiveOutcome, OutputFormat,
    mock_link::{MockLink, captured_with_direction},
    test_support,
};

const LOCAL: [u8; 6] = [2, 0, 0, 0, 0, 1];
const EXPECTED: [u8; 6] = [2, 0, 0, 0, 0, 2];
const OTHER: [u8; 6] = [2, 0, 0, 0, 0, 3];
const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const TARGET: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 20);

fn prepared(expected: Option<[u8; 6]>, max_packets: u32) -> Result<ArpProbe, Box<dyn StdError>> {
    let expected = expected.map(MacAddress::new).transpose()?;
    Ok(ArpProbe::new(
        MacAddress::new(LOCAL)?,
        SOURCE,
        TARGET,
        expected,
        Limits::new(Duration::from_millis(100), max_packets, 1024)?,
    )?)
}

fn reply_frame(sender: [u8; 6]) -> Result<CapturedFrame, Box<dyn StdError>> {
    let mut bytes = Vec::with_capacity(60);
    bytes.extend_from_slice(&LOCAL);
    bytes.extend_from_slice(&sender);
    bytes.extend_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 2]);
    bytes.extend_from_slice(&sender);
    bytes.extend_from_slice(&TARGET.octets());
    bytes.extend_from_slice(&LOCAL);
    bytes.extend_from_slice(&SOURCE.octets());
    bytes.resize(60, 0);
    captured_with_direction(&bytes, test_support::identity()?, Direction::Inbound)
}

fn run_json(
    probe: &ArpProbe,
    mut link: MockLink,
    cancelled: bool,
    close_error: Option<&io::Error>,
) -> Result<(ActiveOutcome, Value), Box<dyn StdError>> {
    let report = probe.run(&mut link, &AtomicBool::new(cancelled))?;
    let mut bytes = Vec::new();
    let outcome = output::write(
        &InterfaceSelector::new("test0")?,
        None,
        probe,
        &report,
        close_error,
        OutputFormat::Json,
        &mut bytes,
    )?;
    Ok((outcome, serde_json::from_slice(&bytes)?))
}

fn link_with_replies(senders: &[[u8; 6]]) -> Result<MockLink, Box<dyn StdError>> {
    let events = senders
        .iter()
        .map(|sender| reply_frame(*sender).map(ReceiveEvent::Frame))
        .collect::<Result<Vec<_>, _>>()?;
    MockLink::new(events)
}

fn assert_pointers(value: &Value, expected: &[(&str, Value)], label: &str) {
    for (pointer, want) in expected {
        assert_eq!(value.pointer(pointer), Some(want), "{label}: {pointer}");
    }
}

#[test]
fn text_reports_conflicting_replies_and_unconfirmed_cleanup() -> Result<(), Box<dyn StdError>> {
    let probe = prepared(Some(EXPECTED), 8)?;
    let mut link = link_with_replies(&[EXPECTED, OTHER])?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    let cleanup = io::Error::other("helper close was not acknowledged");
    let mut bytes = Vec::new();
    let outcome = output::write(
        &InterfaceSelector::new("test0")?,
        None,
        &probe,
        &report,
        Some(&cleanup),
        OutputFormat::Text,
        &mut bytes,
    )?;
    let text = std::str::from_utf8(&bytes)?;
    assert_eq!(outcome, ActiveOutcome::Incomplete);
    for expected in [
        "ARP probe: 192.0.2.20 on test0 (index 5)",
        "Status: unexpected_identity  completion: incomplete",
        "Reply: 02:00:00:00:00:02  expected match: yes",
        "Reply: 02:00:00:00:00:03  expected match: no",
        "Conflicting identities: yes",
        "Helper cleanup: unconfirmed (helper close was not acknowledged)",
        "physical delivery unconfirmed",
        "ARP replies are unauthenticated",
        "VLAN: none on selected interface",
        "Scope validation: sampled",
    ] {
        assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
    }
    Ok(())
}

#[test]
fn conflicting_claims_without_an_expected_mac_are_a_finding() -> Result<(), Box<dyn StdError>> {
    let probe = prepared(None, 8)?;
    let (outcome, value) = run_json(&probe, link_with_replies(&[EXPECTED, OTHER])?, false, None)?;
    assert_eq!(outcome, ActiveOutcome::Findings);
    crate::fixture_assert::sampled_non_vlan_scope(&value);
    assert_pointers(
        &value,
        &[
            ("/status", json!("observed")),
            ("/conflicting_identities", json!(true)),
            ("/replies/0/matches_expected", Value::Null),
        ],
        "conflicting_without_expected",
    );
    Ok(())
}

#[test]
fn json_reports_actual_reply_claims_and_socket_acceptance_without_implying_authentication()
-> Result<(), Box<dyn StdError>> {
    let probe = prepared(Some(EXPECTED), 8)?;
    let (outcome, value) = run_json(&probe, link_with_replies(&[EXPECTED, OTHER])?, false, None)?;
    assert_eq!(outcome, ActiveOutcome::Findings);
    assert!(value.pointer("/limits/timeout_ms").is_none());
    assert_pointers(
        &value,
        &[
            ("/limits/requested_timeout_ms", json!(100)),
            ("/status", json!("unexpected_identity")),
            ("/conflicting_identities", json!(true)),
            ("/tx/attempt_scope", json!("link_send_call")),
            ("/tx/accepted_packets", json!(1)),
            ("/tx/delivery_confirmed", json!(false)),
            ("/authenticated", json!(false)),
        ],
        "json_reply_claims",
    );
    let replies = value
        .get("replies")
        .and_then(Value::as_array)
        .ok_or("missing replies")?;
    assert_eq!(replies.len(), 2);
    assert!(
        replies
            .iter()
            .any(|reply| reply.get("matches_expected") == Some(&json!(false)))
    );
    let observed = replies
        .iter()
        .find(|reply| reply.get("mac") == Some(&json!("02:00:00:00:00:03")))
        .ok_or("missing unexpected reply")?;
    crate::fixture_assert::frame_hex(observed, reply_frame(OTHER)?.bytes())?;
    let limitation = value
        .get("limitation")
        .and_then(Value::as_str)
        .ok_or("missing limitation")?;
    assert!(limitation.contains("sampled"), "{limitation}");
    Ok(())
}

#[test]
fn known_outbound_request_is_counted_without_making_the_reply_incomplete()
-> Result<(), Box<dyn StdError>> {
    let probe = prepared(Some(EXPECTED), 8)?;
    let outbound = captured_with_direction(
        probe.frame(),
        test_support::identity()?,
        Direction::Outbound,
    )?;
    let link = MockLink::new([
        ReceiveEvent::Frame(outbound),
        ReceiveEvent::Frame(reply_frame(EXPECTED)?),
    ])?;
    let (outcome, value) = run_json(&probe, link, false, None)?;
    assert_eq!(outcome, ActiveOutcome::Completed);
    assert_pointers(
        &value,
        &[
            ("/completion", json!("complete")),
            ("/rx/outbound_packets", json!(1)),
            ("/rx/unscoped_packets", json!(0)),
        ],
        "outbound_request",
    );
    Ok(())
}

struct QualityCase {
    name: &'static str,
    max_packets: u32,
    replies: &'static [[u8; 6]],
    cancelled: bool,
    close_error: Option<&'static str>,
    configure: fn(&mut MockLink),
    outcome: ActiveOutcome,
    reply_count: Option<usize>,
    checks: Vec<(&'static str, Value)>,
}

impl QualityCase {
    fn new(
        name: &'static str,
        replies: &'static [[u8; 6]],
        outcome: ActiveOutcome,
        checks: impl Into<Vec<(&'static str, Value)>>,
    ) -> Self {
        Self {
            name,
            max_packets: 8,
            replies,
            cancelled: false,
            close_error: None,
            configure: |_| {},
            outcome,
            reply_count: None,
            checks: checks.into(),
        }
    }

    const fn with_reply_count(mut self, count: usize) -> Self {
        self.reply_count = Some(count);
        self
    }

    const fn with_config(mut self, configure: fn(&mut MockLink)) -> Self {
        self.configure = configure;
        self
    }

    const fn with_max_packets(mut self, max_packets: u32) -> Self {
        self.max_packets = max_packets;
        self
    }

    const fn with_cancelled(mut self) -> Self {
        self.cancelled = true;
        self
    }

    const fn with_close_error(mut self, message: &'static str) -> Self {
        self.close_error = Some(message);
        self
    }
}

fn run_quality_cases(cases: &[QualityCase]) -> Result<(), Box<dyn StdError>> {
    for case in cases {
        let probe = prepared(None, case.max_packets)?;
        let mut link = link_with_replies(case.replies)?;
        (case.configure)(&mut link);
        let close = case.close_error.map(io::Error::other);
        let (outcome, value) = run_json(&probe, link, case.cancelled, close.as_ref())?;
        assert_eq!(outcome, case.outcome, "{}", case.name);
        if let Some(count) = case.reply_count {
            assert_eq!(
                value.get("replies").and_then(Value::as_array).map(Vec::len),
                Some(count),
                "{}: reply count",
                case.name
            );
        }
        assert_pointers(&value, &case.checks, case.name);
    }
    Ok(())
}

#[test]
fn summary_receive_and_limit_errors_preserve_evidence() -> Result<(), Box<dyn StdError>> {
    run_quality_cases(&[
        QualityCase::new(
            "vlan_change_after_reply",
            &[EXPECTED],
            ActiveOutcome::Incomplete,
            [
                ("/transport_error/code", json!("scope_changed")),
                ("/completion", json!("incomplete")),
            ],
        )
        .with_reply_count(1)
        .with_config(|link| {
            link.receive_error = Some(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    l2_active_linux::VlanScopeChanged,
                )
            });
        }),
        QualityCase::new(
            "receive_permission_denied",
            &[EXPECTED],
            ActiveOutcome::Incomplete,
            [
                ("/status", json!("observed")),
                ("/rx/collection_packets", json!(1)),
                ("/rx/total_packets", Value::Null),
                ("/transport_error/code", json!("permission_denied")),
            ],
        )
        .with_reply_count(1)
        .with_config(|link| {
            link.receive_error =
                Some(|| io::Error::new(io::ErrorKind::PermissionDenied, "capture denied"));
        }),
        QualityCase::new(
            "packet_limit",
            &[EXPECTED],
            ActiveOutcome::Incomplete,
            [
                ("/status", json!("observed")),
                ("/completion", json!("incomplete")),
                ("/stop_reason", json!("packet_limit")),
            ],
        )
        .with_reply_count(1)
        .with_max_packets(1),
        QualityCase::new(
            "backend_deadline",
            &[EXPECTED],
            ActiveOutcome::Incomplete,
            [
                ("/status", json!("observed")),
                ("/completion", json!("incomplete")),
                ("/stop_reason", json!("backend_deadline")),
            ],
        )
        .with_reply_count(1)
        .with_config(|link| link.events.push_back(ReceiveEvent::BackendTimedOut)),
    ])
}

#[test]
fn cleanup_and_backlog_invariants_preserve_evidence() -> Result<(), Box<dyn StdError>> {
    run_quality_cases(&[
        QualityCase::new(
            "cleanup_failure",
            &[EXPECTED],
            ActiveOutcome::Incomplete,
            [
                ("/status", json!("observed")),
                ("/completion", json!("incomplete")),
                ("/cleanup/confirmed", json!(false)),
                ("/cleanup/error", json!("helper close was not acknowledged")),
            ],
        )
        .with_reply_count(1)
        .with_close_error("helper close was not acknowledged"),
        QualityCase::new(
            "backlog_query_error",
            &[EXPECTED],
            ActiveOutcome::Incomplete,
            [
                ("/backlog_error/code", json!("permission_denied")),
                ("/rx/final_backlog", Value::Null),
            ],
        )
        .with_reply_count(1)
        .with_config(|link| {
            link.backlog_error =
                Some(|| io::Error::new(io::ErrorKind::PermissionDenied, "backlog unavailable"));
        }),
        QualityCase::new(
            "pending_final_backlog",
            &[EXPECTED],
            ActiveOutcome::Incomplete,
            [
                ("/status", json!("observed")),
                ("/rx/final_backlog", json!(true)),
            ],
        )
        .with_reply_count(1)
        .with_config(|link| link.backlog = Some(true)),
        QualityCase::new(
            "unknown_final_backlog",
            &[EXPECTED],
            ActiveOutcome::Incomplete,
            [
                ("/status", json!("observed")),
                ("/rx/final_backlog", Value::Null),
            ],
        )
        .with_reply_count(1)
        .with_config(|link| link.backlog = None),
    ])
}

#[test]
fn accounting_transmit_and_silence_invariants() -> Result<(), Box<dyn StdError>> {
    run_quality_cases(&[
        QualityCase::new(
            "no_reply_inconclusive",
            &[],
            ActiveOutcome::Incomplete,
            [("/status", json!("inconclusive"))],
        )
        .with_reply_count(0),
        QualityCase::new(
            "cancelled_core_session",
            &[],
            ActiveOutcome::Cancelled,
            [
                ("/stop_reason", json!("cancelled")),
                ("/completion", json!("cancelled")),
                ("/tx/attempted", json!(false)),
            ],
        )
        .with_cancelled(),
        QualityCase::new(
            "unavailable_pre_send_accounting",
            &[],
            ActiveOutcome::Incomplete,
            [
                ("/stop_reason", json!("accounting_unavailable")),
                ("/rx/setup_packets", Value::Null),
                ("/rx/total_packets", Value::Null),
            ],
        )
        .with_config(|link| link.pre_send = None),
        QualityCase::new(
            "confirmed_pre_send_drain_totals",
            &[EXPECTED],
            ActiveOutcome::Completed,
            [
                ("/rx/setup_packets", json!(2)),
                ("/rx/total_packets", json!(3)),
                ("/rx/total_bytes", json!(160)),
            ],
        )
        .with_reply_count(1)
        .with_config(|link| link.pre_send = Some(PreSendUsage::new(2, 100))),
        QualityCase::new(
            "send_acknowledgement_unconfirmed",
            &[],
            ActiveOutcome::Incomplete,
            [
                ("/tx/attempted", json!(true)),
                ("/tx/acceptance", json!("unconfirmed")),
                ("/tx/accepted_packets", json!(0)),
            ],
        )
        .with_config(|link| {
            link.send_error = Some(|| {
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "send acknowledgement unavailable",
                )
            });
        }),
    ])
}
