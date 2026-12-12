use std::io;

use l2_active_linux::{ArpLabCompletion, ArpLabEvidence};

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

#[test]
fn decisions() {
    assert_eq!(
        complete(ArpLabEvidence::RedirectionObserved).outcome,
        ActiveOutcome::Findings
    );
    assert_eq!(
        complete(ArpLabEvidence::NoRedirectionObserved).outcome,
        ActiveOutcome::Completed
    );
    assert_eq!(
        complete(ArpLabEvidence::Incomplete).outcome,
        ActiveOutcome::Incomplete
    );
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
    let mut output = Vec::new();
    write_model(result, OutputFormat::Json, &mut output)?;
    let report: serde_json::Value = serde_json::from_slice(&output)?;
    assert_eq!(
        report.get("status").and_then(serde_json::Value::as_str),
        Some("redirection_observed")
    );
    assert_eq!(
        report.get("completion").and_then(serde_json::Value::as_str),
        Some("cancelled")
    );
    assert_eq!(
        report
            .get("topology_cleanup")
            .and_then(serde_json::Value::as_str),
        Some("unconfirmed")
    );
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
    let result = complete(ArpLabEvidence::RedirectionObserved);
    let mut output = Vec::new();
    write_model(result, OutputFormat::Json, &mut output)?;
    let report: serde_json::Value = serde_json::from_slice(&output)?;
    assert_eq!(
        report.get("operation").and_then(serde_json::Value::as_str),
        Some("arp_lab")
    );
    assert_eq!(
        report.get("status").and_then(serde_json::Value::as_str),
        Some("redirection_observed")
    );
    assert_eq!(
        report.get("completion").and_then(serde_json::Value::as_str),
        Some("complete")
    );
    assert_eq!(
        report
            .get("authenticated")
            .and_then(serde_json::Value::as_bool),
        Some(true)
    );
    assert_eq!(
        report.get("scope").and_then(serde_json::Value::as_str),
        Some("tool_owned_private_namespaces")
    );
    assert_eq!(
        report
            .get("restoration")
            .and_then(serde_json::Value::as_str),
        Some("confirmed")
    );
    assert_eq!(
        report
            .get("topology_cleanup")
            .and_then(serde_json::Value::as_str),
        Some("confirmed")
    );
    assert!(
        report
            .get("limitation")
            .and_then(serde_json::Value::as_str)
            .is_some()
    );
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
    assert!(output.contains("Status: no redirection observed\n"));
    assert!(output.contains("ARP restoration: confirmed\n"));
    assert!(output.contains("Topology cleanup: confirmed\n"));
    assert!(output.contains("Scope: tool-owned private namespaces\n"));
    Ok(())
}
