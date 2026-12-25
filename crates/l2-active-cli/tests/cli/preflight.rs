use std::{error::Error as StdError, io, net::IpAddr, sync::atomic::AtomicBool};

use serde_json::{Value, json};

use super::{
    HelperStage, PreflightStop, cancelled_discovery, require_acknowledgements, write_stopped,
};
use crate::{ActiveOutcome, Error, OutputFormat};

#[cfg(target_os = "linux")]
#[test]
fn lookup_respects_both_deadlines() -> Result<(), Error> {
    use std::time::{Duration, Instant};

    let now = Instant::now();
    // Even a budget that is already exhausted must reach discovery unchanged
    assert_eq!(super::lookup_deadline(now)?, now);
    let short = now + Duration::from_millis(500);
    assert_eq!(super::lookup_deadline(short)?, short);

    // A longer operation still caps each lookup at two seconds
    let lookup = super::lookup_deadline(now + Duration::from_secs(30))?;
    assert!(lookup >= now + Duration::from_secs(2));
    assert!(lookup <= Instant::now() + Duration::from_secs(2));
    Ok(())
}

#[test]
fn interrupted_discovery_is_cancelled_only_when_cancellation_was_requested() {
    let interrupted = || Error::Discovery(io::Error::new(io::ErrorKind::Interrupted, "stopped"));
    assert!(matches!(
        cancelled_discovery::<()>(Err(interrupted()), &AtomicBool::new(true)),
        Ok(None)
    ));
    assert!(matches!(
        cancelled_discovery::<()>(Err(interrupted()), &AtomicBool::new(false)),
        Err(Error::Discovery(_))
    ));
    let missing = Error::Discovery(io::Error::new(io::ErrorKind::NotFound, "missing"));
    assert!(matches!(
        cancelled_discovery::<()>(Err(missing), &AtomicBool::new(true)),
        Err(Error::Discovery(_))
    ));
    assert!(matches!(
        cancelled_discovery(Ok(4), &AtomicBool::new(false)),
        Ok(Some(4))
    ));
}

#[test]
fn acknowledgement_flags_required() {
    assert!(require_acknowledgements(true, true, "test assessment").is_ok());
    for (disruptive, dedicated) in [(false, true), (true, false), (false, false)] {
        let result = require_acknowledgements(disruptive, dedicated, "test assessment");
        assert!(
            matches!(
                result,
                Err(Error::Scope(ref err))
                    if err.kind() == io::ErrorKind::PermissionDenied
                        && err.to_string().contains("test assessment")
            ),
            "unexpected result for ({disruptive}, {dedicated}): {result:?}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn preflight_error_classification() {
    let cancelled = AtomicBool::new(true);
    let running = AtomicBool::new(false);

    assert!(matches!(
        super::discovery_failure(io::ErrorKind::Interrupted.into(), &cancelled),
        Ok(PreflightStop::Cancelled)
    ));
    assert!(matches!(
        super::discovery_failure(io::ErrorKind::Interrupted.into(), &running),
        Err(Error::Discovery(_))
    ));
    assert!(matches!(
        super::discovery_failure(io::ErrorKind::TimedOut.into(), &running),
        Ok(PreflightStop::DiscoveryTimeout)
    ));
    assert!(matches!(
        super::discovery_failure(io::ErrorKind::NotFound.into(), &cancelled),
        Err(Error::Discovery(_))
    ));

    assert!(matches!(
        super::open_failure(io::ErrorKind::Interrupted.into(), &cancelled),
        Ok(PreflightStop::Cancelled)
    ));
    assert!(matches!(
        super::open_failure(io::ErrorKind::Interrupted.into(), &running),
        Err(Error::Helper(_))
    ));
    assert!(matches!(
        super::open_failure(io::ErrorKind::TimedOut.into(), &running),
        Ok(PreflightStop::HelperTimeout)
    ));
    assert!(matches!(
        super::open_failure(io::ErrorKind::PermissionDenied.into(), &cancelled),
        Err(Error::Helper(_))
    ));
}

#[cfg(target_os = "linux")]
struct StoppedExpectation {
    stop: PreflightStop,
    stage: HelperStage,
    target: Option<IpAddr>,
    outcome: ActiveOutcome,
    status: &'static str,
    completion: &'static str,
    reason: &'static str,
    stage_str: &'static str,
    cleanup: &'static str,
}

#[cfg(target_os = "linux")]
fn assert_stopped_case(
    selector: &l2_active_linux::InterfaceSelector,
    case: &StoppedExpectation,
) -> Result<(), Box<dyn StdError>> {
    let mut json_buf = Vec::new();
    let outcome = write_stopped(
        "arp_probe",
        selector,
        case.target,
        OutputFormat::Json,
        &mut json_buf,
        case.stop,
        case.stage,
    )?;
    assert_eq!(outcome, case.outcome);
    let value: Value = serde_json::from_slice(&json_buf)?;
    for (pointer, expected) in [
        ("/operation", json!("arp_probe")),
        ("/status", json!(case.status)),
        ("/completion", json!(case.completion)),
        ("/stop_reason", json!(case.reason)),
        ("/stage", json!(case.stage_str)),
        ("/scope/interface", json!("test0")),
        ("/tx/attempted", json!(false)),
        ("/tx/acceptance", json!("not_attempted")),
        ("/tx/delivery_confirmed", json!(false)),
        ("/cleanup/state", json!(case.cleanup)),
    ] {
        assert_eq!(
            value.pointer(pointer),
            Some(&expected),
            "{} {pointer}",
            case.reason
        );
    }
    assert_eq!(
        value.pointer("/scope/target").and_then(Value::as_str),
        case.target.map(|_| "192.0.2.10")
    );

    let mut text_buf = Vec::new();
    let text_outcome = write_stopped(
        "arp_probe",
        selector,
        case.target,
        OutputFormat::Text,
        &mut text_buf,
        case.stop,
        case.stage,
    )?;
    assert_eq!(text_outcome, case.outcome);
    let text = String::from_utf8(text_buf)?;
    assert!(
        text.contains(&format!(
            "arp_probe {} before transmission; helper cleanup: {}",
            case.reason, case.cleanup
        )),
        "{text}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn write_stopped_rendering() -> Result<(), Box<dyn StdError>> {
    let selector = l2_active_linux::InterfaceSelector::new("test0")?;
    let target: IpAddr = "192.0.2.10".parse()?;
    let cases = [
        StoppedExpectation {
            stop: PreflightStop::Cancelled,
            stage: HelperStage::NotStarted,
            target: Some(target),
            outcome: ActiveOutcome::Cancelled,
            status: "cancelled",
            completion: "cancelled",
            reason: "cancelled",
            stage_str: "preflight",
            cleanup: "not_started",
        },
        StoppedExpectation {
            stop: PreflightStop::DiscoveryTimeout,
            stage: HelperStage::NotStarted,
            target: None,
            outcome: ActiveOutcome::Incomplete,
            status: "inconclusive",
            completion: "incomplete",
            reason: "discovery_timeout",
            stage_str: "preflight",
            cleanup: "not_started",
        },
        StoppedExpectation {
            stop: PreflightStop::HelperTimeout,
            stage: HelperStage::Opening,
            target: Some(target),
            outcome: ActiveOutcome::Incomplete,
            status: "inconclusive",
            completion: "incomplete",
            reason: "helper_open_timeout",
            stage_str: "helper_open",
            cleanup: "unconfirmed",
        },
    ];
    for case in &cases {
        assert_stopped_case(&selector, case)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn write_stopped_json_escapes_bidi_and_c1_controls() -> Result<(), Box<dyn StdError>> {
    let selector = l2_active_linux::InterfaceSelector::new("test0")?;
    let mut json_buf = Vec::new();
    let outcome = write_stopped(
        "probe\u{202e}\u{0085}",
        &selector,
        None,
        OutputFormat::Json,
        &mut json_buf,
        PreflightStop::Cancelled,
        HelperStage::NotStarted,
    )?;
    assert_eq!(outcome, ActiveOutcome::Cancelled);
    let raw = String::from_utf8(json_buf)?;
    assert!(
        !raw.contains('\u{202e}') && !raw.contains('\u{0085}'),
        "{raw}"
    );
    assert!(raw.contains("\\u202e") && raw.contains("\\u0085"), "{raw}");
    let value: Value = serde_json::from_str(&raw)?;
    assert_eq!(
        value.get("operation").and_then(Value::as_str),
        Some("probe\u{202e}\u{0085}")
    );
    Ok(())
}
