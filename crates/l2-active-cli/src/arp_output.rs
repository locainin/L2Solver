//! Render source-qualified ARP replies and separate execution quality

#[cfg(test)]
#[path = "../tests/cli/arp_output.rs"]
mod tests;

use std::{
    io::{self, Write},
    net::Ipv4Addr,
};

use l2_active::{ArpProbe, ArpReport};
use l2_active_linux::{InterfaceSelector, VlanInfo};
use serde::Serialize;

use super::{
    ActiveOutcome, Error, OutputFormat, format_mac,
    interface_view::InterfaceView,
    report_common::{
        self, CapturedFrameView, ProbeHeader, SendMode, expected_match_label, map_entries,
        neighbor_evidence, neighbor_status_name,
    },
};

const LIMITATION: &str = "ARP replies are unauthenticated and do not establish freshness or protection; link state and queue readiness are sampled and cannot exclude brief outages, prior loss, or later arrivals";

#[derive(Serialize)]
struct Scope {
    source_ip: Ipv4Addr,
    source_mac: String,
    target: Ipv4Addr,
    expected_mac: Option<String>,
}

#[derive(Serialize)]
struct Reply {
    mac: String,
    matches_expected: Option<bool>,
    #[serde(flatten)]
    frame: CapturedFrameView,
}

#[derive(Serialize)]
struct Body {
    conflicting_identities: bool,
    authenticated: bool,
    replies: Vec<Reply>,
}

pub fn write(
    interface: &InterfaceSelector,
    vlan: Option<VlanInfo>,
    probe: &ArpProbe,
    report: &ArpReport,
    close_error: Option<&io::Error>,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let header = ProbeHeader {
        operation: "arp_probe",
        status: neighbor_status_name(report.status()),
        evidence: neighbor_evidence(report.status(), report.has_conflicting_identities()),
        interface,
        vlan,
        limits: probe.limits(),
        summary: report.summary(),
        send_mode: SendMode::Single,
        close_error,
        limitation: LIMITATION,
    };
    report_common::write_probe(
        &header,
        format,
        output,
        |scope, outcome, output| write_text(scope, probe, report, close_error, outcome, output),
        || {
            let replies = map_entries(report.observations(), |observation| {
                Ok(Reply {
                    mac: format_mac(observation.mac().bytes()),
                    matches_expected: report.expected_match(observation.mac()),
                    frame: CapturedFrameView::new(observation.frame())?,
                })
            })?;
            Ok((
                Scope {
                    source_ip: probe.source_ip(),
                    source_mac: format_mac(probe.source_mac().bytes()),
                    target: probe.target(),
                    expected_mac: probe.expected().map(|mac| format_mac(mac.bytes())),
                },
                Body {
                    conflicting_identities: report.has_conflicting_identities(),
                    authenticated: false,
                    replies,
                },
            ))
        },
    )
}

fn write_text(
    scope: &InterfaceView<'_>,
    probe: &ArpProbe,
    report: &ArpReport,
    close_error: Option<&io::Error>,
    outcome: ActiveOutcome,
    output: &mut impl Write,
) -> Result<(), Error> {
    let summary = report.summary();
    writeln!(
        output,
        "ARP probe: {} on {} (index {})",
        probe.target(),
        scope.name().escape_debug(),
        summary.interface().ifindex()
    )
    .map_err(Error::Output)?;
    scope.write_text(output)?;
    writeln!(
        output,
        "Source: {} ({})",
        probe.source_ip(),
        format_mac(probe.source_mac().bytes())
    )
    .map_err(Error::Output)?;
    writeln!(
        output,
        "Status: {}  completion: {}  stop: {}",
        neighbor_status_name(report.status()),
        report_common::completion_name(outcome),
        report_common::stop_name(summary.stop_reason())
    )
    .map_err(Error::Output)?;
    report_common::write_text_quality(summary, close_error, output)?;
    for observation in report.observations() {
        writeln!(
            output,
            "Reply: {}  expected match: {}",
            format_mac(observation.mac().bytes()),
            expected_match_label(report.expected_match(observation.mac()))
        )
        .map_err(Error::Output)?;
    }
    writeln!(
        output,
        "Conflicting identities: {}",
        if report.has_conflicting_identities() {
            "yes"
        } else {
            "no"
        }
    )
    .map_err(Error::Output)
}
