use std::{error::Error, io, net::Ipv4Addr, sync::atomic::AtomicBool, time::Duration};

use l2_active::{ArpProbe, Limits, ReceiveEvent};
use l2_capture::LinuxInterfaceIdentity;
use l2_onpath::MacAddress;
use serde_json::{Value, json};

use super::{Context, Endpoint, write, write_stopped};
use crate::{
    ActiveOutcome, OutputFormat,
    listen_output::collection::Disclosure,
    mock_link::MockLink,
    vlan_assessment::engine::{Assessment, Attempt, FailureStage, SkipReason, Step},
};

fn context() -> Result<Context<'static>, Box<dyn Error>> {
    Ok(Context {
        control: Endpoint {
            name: "control0",
            identity: LinuxInterfaceIdentity::new(1, 2, 3, 4, 5)?,
            vlan: None,
            source_ip: Ipv4Addr::new(192, 0, 2, 1),
            source_mac: MacAddress::new([2, 0, 0, 0, 0, 1])?,
        },
        test: Endpoint {
            name: "test0",
            identity: LinuxInterfaceIdentity::new(1, 2, 3, 6, 7)?,
            vlan: None,
            source_ip: Ipv4Addr::new(192, 0, 2, 2),
            source_mac: MacAddress::new([2, 0, 0, 0, 0, 2])?,
        },
        target: Ipv4Addr::new(192, 0, 2, 9),
        expected: MacAddress::new([2, 0, 0, 0, 0, 9])?,
        budget: Limits::new(Duration::from_secs(3), 10, 1_000)?,
        disclosure: Disclosure::OmitRaw,
    })
}

fn reply_bytes(
    context: &Context<'_>,
    endpoint: &Endpoint<'_>,
    responder: MacAddress,
    pad: [u8; 8],
) -> Result<Vec<u8>, Box<dyn Error>> {
    let limits = Limits::new(Duration::from_millis(20), 10, 1_000)?;
    let probe = ArpProbe::new(
        endpoint.source_mac,
        endpoint.source_ip,
        context.target,
        Some(context.expected),
        limits,
    )?;
    let mut bytes = probe.frame().to_vec();
    for (range, value) in [
        (0..6, endpoint.source_mac.bytes().as_slice()),
        (6..12, responder.bytes().as_slice()),
        (20..22, &[0, 2][..]),
        (22..28, responder.bytes().as_slice()),
        (28..32, context.target.octets().as_slice()),
        (32..38, endpoint.source_mac.bytes().as_slice()),
        (38..42, endpoint.source_ip.octets().as_slice()),
        (42..50, pad.as_slice()),
    ] {
        bytes
            .get_mut(range)
            .ok_or("short ARP request")?
            .copy_from_slice(value);
    }
    Ok(bytes)
}

fn observed_with(
    context: &Context<'_>,
    endpoint: &Endpoint<'_>,
    responder: MacAddress,
    pad: [u8; 8],
) -> Result<Step, Box<dyn Error>> {
    let limits = Limits::new(Duration::from_millis(20), 10, 1_000)?;
    let probe = ArpProbe::new(
        endpoint.source_mac,
        endpoint.source_ip,
        context.target,
        Some(context.expected),
        limits,
    )?;
    let bytes = reply_bytes(context, endpoint, responder, pad)?;
    let frame = crate::test_support::captured(bytes, Some(endpoint.identity), 60)?;
    let mut link = MockLink::new([ReceiveEvent::Frame(frame), ReceiveEvent::TimedOut])?;
    link.identity = endpoint.identity;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    Ok(Step::Attempted {
        limits,
        outcome: Attempt::Report {
            report,
            close_error: None,
        },
    })
}

fn observed(context: &Context<'_>, endpoint: &Endpoint<'_>) -> Result<Step, Box<dyn Error>> {
    observed_with(context, endpoint, context.expected, *b"PADMARK!")
}

fn render(
    context: &Context<'_>,
    result: &Assessment,
    cancelled: bool,
    format: OutputFormat,
) -> Result<(ActiveOutcome, String), Box<dyn Error>> {
    let mut output = Vec::new();
    let outcome = write(
        context,
        result,
        &AtomicBool::new(cancelled),
        format,
        &mut output,
    )?;
    Ok((outcome, String::from_utf8(output)?))
}

fn render_json(
    context: &Context<'_>,
    result: &Assessment,
    cancelled: bool,
) -> Result<(ActiveOutcome, Value, String), Box<dyn Error>> {
    let (outcome, raw) = render(context, result, cancelled, OutputFormat::Json)?;
    let value = serde_json::from_str(&raw)?;
    Ok((outcome, value, raw))
}

#[test]
fn three_complete_matching_claims_are_reported_without_authentication() -> Result<(), Box<dyn Error>>
{
    let context = context()?;
    let result = Assessment {
        before: observed(&context, &context.control)?,
        test: observed(&context, &context.test)?,
        after: observed(&context, &context.control)?,
    };
    let (outcome, json, raw) = render_json(&context, &result, false)?;
    assert_eq!(outcome, ActiveOutcome::Findings);
    for (pointer, expected) in [
        ("/status", json!("expected_claim_observed")),
        ("/control_claims_observed", json!(true)),
        ("/authenticated", json!(false)),
        ("/test/replies/0/matches_expected", json!(true)),
        ("/test/tx/accepted_packets", json!(1)),
    ] {
        assert_eq!(json.pointer(pointer), Some(&expected), "{pointer}");
    }
    assert!(json.pointer("/test/replies/0/frame_hex").is_none());
    assert!(!raw.contains("5041444d41524b21"));
    let (_, text) = render(&context, &result, false, OutputFormat::Text)?;
    assert!(!text.contains("5041444d41524b21"));
    Ok(())
}

#[test]
fn raw_frame_is_included_only_after_explicit_opt_in() -> Result<(), Box<dyn Error>> {
    let mut context = context()?;
    context.disclosure = Disclosure::IncludeRaw;
    let result = Assessment {
        before: observed(&context, &context.control)?,
        test: observed(&context, &context.test)?,
        after: observed(&context, &context.control)?,
    };
    let control_hex = crate::report_common::frame_hex(&reply_bytes(
        &context,
        &context.control,
        context.expected,
        *b"PADMARK!",
    )?)?;
    let test_hex = crate::report_common::frame_hex(&reply_bytes(
        &context,
        &context.test,
        context.expected,
        *b"PADMARK!",
    )?)?;
    let (_, json, _) = render_json(&context, &result, false)?;
    let (_, text) = render(&context, &result, false, OutputFormat::Text)?;
    for (phase, expected_hex) in [
        ("control_before", control_hex.as_str()),
        ("test", test_hex.as_str()),
        ("control_after", control_hex.as_str()),
    ] {
        let raw = json
            .pointer(&format!("/{phase}/replies/0/frame_hex"))
            .and_then(Value::as_str)
            .ok_or("missing explicitly requested raw frame")?;
        assert!(
            raw.bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')),
            "{phase} frame_hex must be lowercase hex"
        );
        assert_eq!(raw, expected_hex, "{phase}");
        assert!(text.contains(expected_hex), "{phase}");
    }
    Ok(())
}

#[test]
fn phase_diagnostics_never_disclose_error_text_even_with_raw_opt_in() -> Result<(), Box<dyn Error>>
{
    let mut context = context()?;
    context.disclosure = Disclosure::IncludeRaw;
    let result = Assessment {
        before: Step::Attempted {
            limits: context.budget,
            outcome: Attempt::Failure {
                stage: FailureStage::Open,
                error: io::Error::new(io::ErrorKind::PermissionDenied, "OPEN-SECRET-MARKER"),
                close_error: Some(io::Error::other("CLEANUP-SECRET-MARKER")),
            },
        },
        test: Step::Skipped(SkipReason::PreviousFailure),
        after: Step::Skipped(SkipReason::PreviousFailure),
    };
    for format in [OutputFormat::Text, OutputFormat::Json] {
        let (_, text) = render(&context, &result, false, format)?;
        assert!(text.contains("permission_denied"));
        assert!(!text.contains("OPEN-SECRET-MARKER"));
        assert!(!text.contains("CLEANUP-SECRET-MARKER"));
    }
    Ok(())
}

#[test]
fn collection_diagnostics_and_cleanup_expose_only_codes_in_both_formats()
-> Result<(), Box<dyn Error>> {
    let mut context = context()?;
    context.disclosure = Disclosure::IncludeRaw;
    let limits = Limits::new(Duration::from_millis(20), 10, 1_000)?;
    let probe = ArpProbe::new(
        context.control.source_mac,
        context.control.source_ip,
        context.target,
        Some(context.expected),
        limits,
    )?;
    let mut link = MockLink::new([])?;
    link.identity = context.control.identity;
    link.receive_error =
        Some(|| io::Error::new(io::ErrorKind::PermissionDenied, "RECEIVE-SECRET-MARKER"));
    link.loss_error = Some(|| io::Error::other("LOSS-SECRET-MARKER"));
    link.backlog_error = Some(|| io::Error::other("BACKLOG-SECRET-MARKER"));
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    let result = Assessment {
        before: Step::Attempted {
            limits,
            outcome: Attempt::Report {
                report,
                close_error: Some(io::Error::other("CLOSE-SECRET-MARKER")),
            },
        },
        test: Step::Skipped(SkipReason::PreviousFailure),
        after: Step::Skipped(SkipReason::PreviousFailure),
    };
    for format in [OutputFormat::Text, OutputFormat::Json] {
        let (_, text) = render(&context, &result, false, format)?;
        assert!(text.contains("permission_denied"));
        for secret in [
            "RECEIVE-SECRET-MARKER",
            "LOSS-SECRET-MARKER",
            "BACKLOG-SECRET-MARKER",
            "CLOSE-SECRET-MARKER",
        ] {
            assert!(!text.contains(secret));
        }
    }
    Ok(())
}

#[test]
fn missing_final_control_keeps_test_evidence_but_marks_completion_incomplete()
-> Result<(), Box<dyn Error>> {
    let context = context()?;
    let result = Assessment {
        before: observed(&context, &context.control)?,
        test: observed(&context, &context.test)?,
        after: Step::Skipped(SkipReason::Budget),
    };
    let (outcome, json, _) = render_json(&context, &result, false)?;
    assert_eq!(outcome, ActiveOutcome::Incomplete);
    for (pointer, expected) in [
        ("/status", json!("expected_claim_observed")),
        ("/completion", json!("incomplete")),
        ("/control_claims_observed", json!(false)),
        ("/test/replies/0/matches_expected", json!(true)),
    ] {
        assert_eq!(json.pointer(pointer), Some(&expected), "{pointer}");
    }
    Ok(())
}

#[test]
fn skipped_assessment_reports_both_scopes_and_inconclusive_status() -> Result<(), Box<dyn Error>> {
    let result = Assessment {
        before: Step::Skipped(SkipReason::Budget),
        test: Step::Skipped(SkipReason::PreviousFailure),
        after: Step::Skipped(SkipReason::PreviousFailure),
    };
    let (outcome, json, _) = render_json(&context()?, &result, false)?;
    assert_eq!(outcome, ActiveOutcome::Incomplete);
    for (pointer, expected) in [
        ("/status", json!("inconclusive")),
        ("/scope/control/interface", json!("control0")),
        ("/scope/test/interface", json!("test0")),
        ("/scope/control/segment_status", json!("unknown")),
        ("/control_before/reason", json!("budget")),
        ("/authenticated", json!(false)),
    ] {
        assert_eq!(json.pointer(pointer), Some(&expected), "{pointer}");
    }
    assert!(json.get("isolation_proved").is_none());
    Ok(())
}

#[test]
fn cancellation_keeps_prior_replies() -> Result<(), Box<dyn Error>> {
    let mut context = context()?;
    context.disclosure = Disclosure::IncludeRaw;
    let unexpected_mac = MacAddress::new([2, 0, 0, 0, 0, 10])?;
    let before_hex = crate::report_common::frame_hex(&reply_bytes(
        &context,
        &context.control,
        context.expected,
        *b"CTRLPAD!",
    )?)?;
    let test_hex = crate::report_common::frame_hex(&reply_bytes(
        &context,
        &context.test,
        unexpected_mac,
        *b"TESTPAD!",
    )?)?;
    assert_ne!(before_hex, test_hex);
    // Cancellation stops the final control after two distinct prior phases finish
    let result = Assessment {
        before: observed_with(&context, &context.control, context.expected, *b"CTRLPAD!")?,
        test: observed_with(&context, &context.test, unexpected_mac, *b"TESTPAD!")?,
        after: Step::Skipped(SkipReason::Cancelled),
    };
    let (outcome, json, _) = render_json(&context, &result, true)?;
    assert_eq!(outcome, ActiveOutcome::Cancelled);
    assert_eq!(json.pointer("/completion"), Some(&json!("cancelled")));
    assert_eq!(
        json.pointer("/control_after/state"),
        Some(&json!("skipped"))
    );
    assert_eq!(
        json.pointer("/control_after/reason"),
        Some(&json!("cancelled"))
    );
    for (phase, mac, matches_expected, expected_hex) in [
        ("control_before", "02:00:00:00:00:09", true, before_hex),
        ("test", "02:00:00:00:00:0a", false, test_hex),
    ] {
        let value = json.get(phase).ok_or("missing collected phase")?;
        assert_eq!(value.get("state"), Some(&json!("collected")), "{phase}");
        let replies = value
            .get("replies")
            .and_then(Value::as_array)
            .ok_or("missing phase replies")?;
        assert_eq!(replies.len(), 1, "{phase}");
        let reply = replies.first().ok_or("missing phase reply")?;
        assert_eq!(reply.get("mac"), Some(&json!(mac)), "{phase}");
        assert_eq!(
            reply.get("matches_expected"),
            Some(&json!(matches_expected)),
            "{phase}"
        );
        assert_eq!(
            reply.get("frame_hex"),
            Some(&json!(expected_hex)),
            "{phase}"
        );
    }
    Ok(())
}

#[test]
fn cancelled_preflight_names_both_interfaces_and_does_not_claim_a_send()
-> Result<(), Box<dyn Error>> {
    let mut output = Vec::new();
    let outcome = write_stopped(
        "control0",
        "test0",
        Ipv4Addr::new(192, 0, 2, 9),
        MacAddress::new([2, 0, 0, 0, 0, 9])?,
        SkipReason::Cancelled,
        OutputFormat::Json,
        &mut output,
    )?;
    assert_eq!(outcome, ActiveOutcome::Cancelled);
    let json: Value = serde_json::from_slice(&output)?;
    for (pointer, expected) in [
        ("/scope/control_interface", json!("control0")),
        ("/scope/test_interface", json!("test0")),
        ("/tx/attempted", json!(false)),
    ] {
        assert_eq!(json.pointer(pointer), Some(&expected), "{pointer}");
    }
    Ok(())
}

#[test]
fn deadline_preflight_and_failure_cleanup_states_are_rendered_accurately()
-> Result<(), Box<dyn Error>> {
    // Non-cancelled preflight stop returns Incomplete and escapes control chars in text mode
    let mut text_out = Vec::new();
    let outcome = write_stopped(
        "ctrl\u{202e}0",
        "test\u{1b}0",
        Ipv4Addr::new(192, 0, 2, 9),
        MacAddress::new([2, 0, 0, 0, 0, 9])?,
        SkipReason::Deadline,
        OutputFormat::Text,
        &mut text_out,
    )?;
    assert_eq!(outcome, ActiveOutcome::Incomplete);
    let text = String::from_utf8(text_out)?;
    assert!(text.contains("deadline"), "{text}");
    assert!(!text.contains('\u{202e}') && !text.contains('\u{1b}'));

    let mut json_out = Vec::new();
    assert_eq!(
        write_stopped(
            "control0",
            "test0",
            Ipv4Addr::new(192, 0, 2, 9),
            MacAddress::new([2, 0, 0, 0, 0, 9])?,
            SkipReason::Deadline,
            OutputFormat::Json,
            &mut json_out,
        )?,
        ActiveOutcome::Incomplete
    );
    let preflight: Value = serde_json::from_slice(&json_out)?;
    assert_eq!(preflight.get("completion"), Some(&json!("incomplete")));
    assert_eq!(preflight.get("stop_reason"), Some(&json!("deadline")));

    // FailureStage cleanup mapping: Prepare -> not_started, Run(None) -> confirmed, Run(Some) -> unconfirmed
    let ctx = context()?;
    let result = Assessment {
        before: Step::Attempted {
            limits: ctx.budget,
            outcome: Attempt::Failure {
                stage: FailureStage::Prepare,
                error: io::Error::new(io::ErrorKind::InvalidInput, "prep"),
                close_error: None,
            },
        },
        test: Step::Attempted {
            limits: ctx.budget,
            outcome: Attempt::Failure {
                stage: FailureStage::Run,
                error: io::Error::new(io::ErrorKind::TimedOut, "run"),
                close_error: None,
            },
        },
        after: Step::Attempted {
            limits: ctx.budget,
            outcome: Attempt::Failure {
                stage: FailureStage::Run,
                error: io::Error::new(io::ErrorKind::TimedOut, "run2"),
                close_error: Some(io::Error::new(io::ErrorKind::BrokenPipe, "close")),
            },
        },
    };
    let (outcome, json, _) = render_json(&ctx, &result, false)?;
    assert_eq!(outcome, ActiveOutcome::Incomplete);
    for (pointer, expected) in [
        ("/control_before/stage", json!("prepare")),
        ("/control_before/cleanup", json!("not_started")),
        ("/control_before/cleanup_error", Value::Null),
        ("/test/stage", json!("run")),
        ("/test/cleanup", json!("confirmed")),
        ("/test/cleanup_error", Value::Null),
        ("/control_after/stage", json!("run")),
        ("/control_after/cleanup", json!("unconfirmed")),
        ("/control_after/cleanup_error", json!("io_error")),
    ] {
        assert_eq!(json.pointer(pointer), Some(&expected), "{pointer}");
    }
    Ok(())
}
