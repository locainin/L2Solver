use std::io;

use l2_active_linux::{ArpLabCompletion, ArpLabEvidence};
use serde_json::{Value, json};

use super::{Model, model, write_model};
use crate::{ActiveOutcome, OutputFormat};

fn complete(evidence: ArpLabEvidence) -> Model {
    model(
        true,
        false,
        evidence,
        ArpLabCompletion::Confirmed,
        ArpLabCompletion::Confirmed,
    )
}

fn render_json(result: Model) -> Result<Value, Box<dyn std::error::Error>> {
    let mut output = Vec::new();
    write_model(result, OutputFormat::Json, &mut output)?;
    Ok(serde_json::from_slice(&output)?)
}

#[test]
fn decisions() {
    for (evidence, expected) in [
        (ArpLabEvidence::RedirectionObserved, ActiveOutcome::Findings),
        (
            ArpLabEvidence::NoRedirectionObserved,
            ActiveOutcome::Completed,
        ),
        (ArpLabEvidence::Incomplete, ActiveOutcome::Incomplete),
    ] {
        assert_eq!(complete(evidence).outcome, expected);
    }
}

#[test]
fn incomplete_cleanup() {
    let result = model(
        true,
        false,
        ArpLabEvidence::RedirectionObserved,
        ArpLabCompletion::Confirmed,
        ArpLabCompletion::Unconfirmed,
    );
    assert_eq!(result.outcome, ActiveOutcome::Findings);
    assert_eq!(result.status, "redirection_observed");
    assert_eq!(result.completion, "incomplete");
}

#[test]
fn incomplete_evidence() {
    let result = complete(ArpLabEvidence::Incomplete);
    assert_eq!(result.outcome, ActiveOutcome::Incomplete);
    assert_eq!(result.status, "incomplete");
    assert_eq!(result.completion, "incomplete");
}

#[test]
fn cancelled_finding() -> Result<(), Box<dyn std::error::Error>> {
    let result = model(
        true,
        true,
        ArpLabEvidence::RedirectionObserved,
        ArpLabCompletion::Confirmed,
        ArpLabCompletion::Unconfirmed,
    );
    assert_eq!(result.outcome, ActiveOutcome::Cancelled);
    let report = render_json(result)?;
    for (field, expected) in [
        ("status", json!("redirection_observed")),
        ("completion", json!("cancelled")),
        ("topology_cleanup", json!("unconfirmed")),
    ] {
        assert_eq!(report.get(field), Some(&expected), "{field}");
    }
    Ok(())
}

#[test]
fn cancellation() {
    let result = model(
        false,
        true,
        ArpLabEvidence::Incomplete,
        ArpLabCompletion::NotStarted,
        ArpLabCompletion::NotStarted,
    );
    assert_eq!(result.outcome, ActiveOutcome::Cancelled);
    assert_eq!(result.completion, "cancelled");
    assert_eq!(result.status, "incomplete");
}

#[test]
fn unauthenticated() {
    let result = model(
        false,
        false,
        ArpLabEvidence::RedirectionObserved,
        ArpLabCompletion::Confirmed,
        ArpLabCompletion::Confirmed,
    );
    assert_eq!(result.outcome, ActiveOutcome::Incomplete);
    assert_eq!(result.status, "incomplete");
}

#[test]
fn json_report() -> Result<(), Box<dyn std::error::Error>> {
    let report = render_json(complete(ArpLabEvidence::RedirectionObserved))?;
    for (field, expected) in [
        ("operation", json!("arp_lab")),
        ("status", json!("redirection_observed")),
        ("completion", json!("complete")),
        ("authenticated", json!(true)),
        ("scope", json!("tool_owned_private_namespaces")),
        ("restoration", json!("confirmed")),
        ("topology_cleanup", json!("confirmed")),
    ] {
        assert_eq!(report.get(field), Some(&expected), "{field}");
    }
    assert!(report.get("limitation").and_then(Value::as_str).is_some());
    Ok(())
}

#[test]
fn text_report() -> io::Result<()> {
    let mut output = Vec::new();
    write_model(
        complete(ArpLabEvidence::NoRedirectionObserved),
        OutputFormat::Text,
        &mut output,
    )
    .map_err(io::Error::other)?;
    let output = String::from_utf8(output).map_err(io::Error::other)?;
    for expected in [
        "Status: no redirection observed\n",
        "ARP restoration: confirmed\n",
        "Topology cleanup: confirmed\n",
        "Scope: tool-owned private namespaces\n",
    ] {
        assert!(output.contains(expected), "missing {expected:?}");
    }
    Ok(())
}
