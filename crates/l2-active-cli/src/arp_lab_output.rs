//! Stable presentation contract for the isolated ARP lab

use std::io::Write;

use l2_active_linux::{ArpLabCompletion, ArpLabEvidence, ArpLabRun};
use serde::Serialize;

use crate::{ActiveOutcome, Error, OutputFormat};

const LIMITATION: &str = "This fixed synthetic lab validates local ARP redirection evidence and cleanup behavior; it does not assess a physical or production network";
const SCOPE: &str = "tool_owned_private_namespaces";

#[derive(Clone, Copy, Serialize)]
struct Model {
    operation: &'static str,
    status: &'static str,
    completion: &'static str,
    authenticated: bool,
    scope: &'static str,
    restoration: &'static str,
    topology_cleanup: &'static str,
    limitation: &'static str,
    #[serde(skip)]
    outcome: ActiveOutcome,
}

pub fn write(
    run: ArpLabRun,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let report = run.report();
    let model = model(
        run.authenticated(),
        run.cancelled(),
        report.evidence(),
        report.restoration(),
        report.topology_cleanup(),
    );
    write_model(model, format, output)?;
    Ok(model.outcome)
}

fn model(
    authenticated: bool,
    cancelled: bool,
    evidence: ArpLabEvidence,
    restoration: ArpLabCompletion,
    topology_cleanup: ArpLabCompletion,
) -> Model {
    let complete = authenticated
        && evidence != ArpLabEvidence::Incomplete
        && restoration == ArpLabCompletion::Confirmed
        && topology_cleanup == ArpLabCompletion::Confirmed;
    let trusted_evidence = if authenticated {
        evidence
    } else {
        ArpLabEvidence::Incomplete
    };
    let outcome = if cancelled {
        ActiveOutcome::Cancelled
    } else {
        match trusted_evidence {
            ArpLabEvidence::RedirectionObserved => ActiveOutcome::Findings,
            ArpLabEvidence::NoRedirectionObserved if complete => ActiveOutcome::Completed,
            ArpLabEvidence::NoRedirectionObserved | ArpLabEvidence::Incomplete => {
                ActiveOutcome::Incomplete
            }
        }
    };
    Model {
        operation: "arp_lab",
        status: trusted_evidence.as_str(),
        completion: if cancelled {
            "cancelled"
        } else if complete {
            "complete"
        } else {
            "incomplete"
        },
        authenticated,
        scope: SCOPE,
        restoration: restoration.as_str(),
        topology_cleanup: topology_cleanup.as_str(),
        limitation: LIMITATION,
        outcome,
    }
}

fn write_model(model: Model, format: OutputFormat, output: &mut impl Write) -> Result<(), Error> {
    match format {
        OutputFormat::Json => {
            serde_json::to_writer(&mut *output, &model).map_err(Error::Json)?;
            writeln!(output).map_err(Error::Output)
        }
        OutputFormat::Text => {
            writeln!(output, "Operation: isolated ARP lab").map_err(Error::Output)?;
            writeln!(output, "Status: {}", model.status.replace('_', " "))
                .map_err(Error::Output)?;
            writeln!(output, "Completion: {}", model.completion).map_err(Error::Output)?;
            writeln!(
                output,
                "Authenticated supervisor: {}",
                if model.authenticated { "yes" } else { "no" }
            )
            .map_err(Error::Output)?;
            writeln!(output, "Scope: tool-owned private namespaces").map_err(Error::Output)?;
            writeln!(output, "ARP restoration: {}", model.restoration).map_err(Error::Output)?;
            writeln!(output, "Topology cleanup: {}", model.topology_cleanup)
                .map_err(Error::Output)?;
            writeln!(output, "Limitation: {LIMITATION}").map_err(Error::Output)
        }
    }
}

#[cfg(test)]
#[path = "../tests/arp_lab/output.rs"]
mod tests;
