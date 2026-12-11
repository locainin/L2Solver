//! Stable presentation contract for the isolated ARP lab

use std::io::Write;

use l2_active_linux::{ArpLabCompletion, ArpLabEvidence, ArpLabRun};
use serde::Serialize;

use crate::{ActiveOutcome, Error, OutputFormat};

const LIMITATION: &str = "This fixed synthetic lab validates local ARP redirection evidence and cleanup behavior; it does not assess a physical or production network";
const SCOPE: &str = "tool_owned_private_namespaces";

#[derive(Clone, Copy)]
struct Model {
    status: &'static str,
    completion: &'static str,
    authenticated: bool,
    restoration: &'static str,
    topology_cleanup: &'static str,
    outcome: ActiveOutcome,
}

#[derive(Serialize)]
struct Report {
    operation: &'static str,
    status: &'static str,
    completion: &'static str,
    authenticated: bool,
    scope: &'static str,
    restoration: &'static str,
    topology_cleanup: &'static str,
    limitation: &'static str,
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
        status: evidence_name(trusted_evidence),
        completion: if cancelled {
            "cancelled"
        } else if complete {
            "complete"
        } else {
            "incomplete"
        },
        authenticated,
        restoration: completion_name(restoration),
        topology_cleanup: completion_name(topology_cleanup),
        outcome,
    }
}

fn write_model(model: Model, format: OutputFormat, output: &mut impl Write) -> Result<(), Error> {
    match format {
        OutputFormat::Json => {
            let report = Report {
                operation: "arp_lab",
                status: model.status,
                completion: model.completion,
                authenticated: model.authenticated,
                scope: SCOPE,
                restoration: model.restoration,
                topology_cleanup: model.topology_cleanup,
                limitation: LIMITATION,
            };
            serde_json::to_writer(&mut *output, &report).map_err(Error::Json)?;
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

const fn evidence_name(evidence: ArpLabEvidence) -> &'static str {
    match evidence {
        ArpLabEvidence::RedirectionObserved => "redirection_observed",
        ArpLabEvidence::NoRedirectionObserved => "no_redirection_observed",
        ArpLabEvidence::Incomplete => "incomplete",
    }
}

const fn completion_name(completion: ArpLabCompletion) -> &'static str {
    match completion {
        ArpLabCompletion::NotStarted => "not_started",
        ArpLabCompletion::Confirmed => "confirmed",
        ArpLabCompletion::Unconfirmed => "unconfirmed",
    }
}

#[cfg(test)]
#[path = "../tests/arp_lab/output.rs"]
mod tests;
