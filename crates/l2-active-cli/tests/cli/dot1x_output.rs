use std::{error::Error as StdError, sync::atomic::AtomicBool, time::Duration};

use clap::Parser;
use l2_active::{Limits, ReceiveEvent, dot1x::Dot1xProbe};
use l2_core::MacAddress;
use serde_json::json;

use super::write;
use crate::{
    ActiveCommand, ActiveOutcome, Cli, Dot1xCommand, Dot1xProbeArgs, OutputFormat,
    fixture_assert::assert_pointers, test_support as support,
};

const REQUEST: &[u8] = include_bytes!("../../../l2-active/tests/dot1x/fixtures/request.bin");

fn options() -> Result<Dot1xProbeArgs, Box<dyn StdError>> {
    let cli = Cli::try_parse_from([
        "l2solver-active",
        "dot1x",
        "probe",
        "--interface",
        "test0",
        "--allow-eapol-start",
        "--dedicated-interface",
    ])?;
    assert_eq!(cli.active.format, OutputFormat::Text);
    let ActiveCommand::Dot1x {
        command: Dot1xCommand::Probe(options),
    } = cli.active.command
    else {
        return Err("expected 802.1X probe".into());
    };
    Ok(options)
}

#[test]
fn default_text_reports_request_without_claiming_authentication() -> Result<(), Box<dyn StdError>> {
    let plan = probe()?;
    let mut link = support::Link::new(vec![frame(REQUEST)?], Some(0))?;
    let report = plan.run(&mut link, &AtomicBool::new(false))?;
    let mut bytes = Vec::new();
    assert_eq!(
        write(
            &options()?,
            None,
            &plan,
            &report,
            None,
            OutputFormat::Text,
            &mut bytes
        )?,
        ActiveOutcome::Completed
    );
    let text = String::from_utf8(bytes)?;
    assert!(text.contains("802.1X probe on test0: observed"), "{text}");
    assert!(
        text.contains(
            "source 02:00:00:00:00:02  destination selected_interface  identifier 41  type 1"
        ),
        "{text}"
    );
    assert!(text.contains("socket acceptance: confirmed"), "{text}");
    assert!(text.contains("Helper cleanup: confirmed"), "{text}");
    assert!(text.contains("do not prove causation"), "{text}");
    Ok(())
}

fn probe() -> Result<Dot1xProbe, Box<dyn StdError>> {
    Ok(Dot1xProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        Limits::new(Duration::from_millis(40), 8, 4096)?,
    )?)
}

fn frame(bytes: &[u8]) -> Result<ReceiveEvent, Box<dyn StdError>> {
    Ok(ReceiveEvent::Frame(crate::mock_link::captured(bytes)?))
}

#[test]
fn observed_request_retains_frame_without_claiming_authentication() -> Result<(), Box<dyn StdError>>
{
    let plan = probe()?;
    let mut link = support::Link::new(vec![frame(REQUEST)?], Some(0))?;
    let report = plan.run(&mut link, &AtomicBool::new(false))?;
    let mut output = Vec::new();
    assert_eq!(
        write(
            &options()?,
            None,
            &plan,
            &report,
            None,
            OutputFormat::Json,
            &mut output
        )?,
        ActiveOutcome::Completed
    );
    let value: serde_json::Value = serde_json::from_slice(&output)?;
    crate::fixture_assert::sampled_non_vlan_scope(&value);
    assert_pointers(
        &value,
        &[
            ("/requests/0/identifier", json!(41)),
            (
                "/requests/0/captured_bytes",
                json!(u64::try_from(REQUEST.len())?),
            ),
            ("/authenticated", json!(false)),
        ],
        "dot1x_observed_request",
    );
    assert_eq!(link.sent.len(), 1);
    Ok(())
}

#[test]
fn malformed_frame_keeps_valid_request_but_makes_completion_incomplete()
-> Result<(), Box<dyn StdError>> {
    let mut malformed = REQUEST.to_vec();
    malformed
        .get_mut(16..18)
        .ok_or("missing EAPOL length")?
        .copy_from_slice(&100_u16.to_be_bytes());
    let plan = probe()?;
    let mut link = support::Link::new(vec![frame(REQUEST)?, frame(&malformed)?], Some(0))?;
    let report = plan.run(&mut link, &AtomicBool::new(false))?;
    let mut output = Vec::new();
    assert_eq!(
        write(
            &options()?,
            None,
            &plan,
            &report,
            None,
            OutputFormat::Json,
            &mut output
        )?,
        ActiveOutcome::Incomplete
    );
    let value: serde_json::Value = serde_json::from_slice(&output)?;
    assert_pointers(
        &value,
        &[
            ("/status", json!("observed")),
            ("/malformed/0/reason", json!("EapolHeader")),
            ("/requests/0/identifier", json!(41)),
        ],
        "dot1x_malformed_keeps_request",
    );
    Ok(())
}

#[test]
fn no_request_is_inconclusive_after_a_clean_window() -> Result<(), Box<dyn StdError>> {
    let plan = probe()?;
    let mut link = support::Link::new(vec![], Some(0))?;
    let report = plan.run(&mut link, &AtomicBool::new(false))?;
    let mut output = Vec::new();
    assert_eq!(
        write(
            &options()?,
            None,
            &plan,
            &report,
            None,
            OutputFormat::Json,
            &mut output
        )?,
        ActiveOutcome::Incomplete
    );
    let value: serde_json::Value = serde_json::from_slice(&output)?;
    assert_eq!(
        value.get("status").and_then(serde_json::Value::as_str),
        Some("inconclusive")
    );
    Ok(())
}
