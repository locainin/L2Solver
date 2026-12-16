//! Present actual neighbor advertisements and their collection quality

#[cfg(test)]
#[path = "../tests/cli/ndp_output.rs"]
mod tests;

use std::{
    io::{self, Write},
    net::Ipv6Addr,
};

use l2_active::{NdpProbe, NdpReport};
use l2_active_linux::VlanInfo;
use serde::Serialize;

use super::{
    ActiveOutcome, Error, NdpProbeArgs, OutputFormat, format_mac,
    report_common::{
        self, CapturedFrameView, ProbeHeader, SendMode, expected_match_label, map_entries,
        neighbor_evidence, neighbor_status_name,
    },
};

const LIMITATION: &str = "Neighbor advertisements are unauthenticated claims and cannot establish freshness or ownership; silence is inconclusive and link state is sampled";

#[derive(Serialize)]
struct Scope {
    source_ip: Ipv6Addr,
    source_prefix_len: u8,
    source_mac: String,
    target: Ipv6Addr,
    expected_mac: Option<String>,
}

#[derive(Serialize)]
struct Reply {
    mac: String,
    source_ip: Ipv6Addr,
    matches_expected: Option<bool>,
    #[serde(flatten)]
    frame: CapturedFrameView,
}

#[derive(Serialize)]
struct Body {
    conflicting_identities: bool,
    unmatched_packets: u32,
    authenticated: bool,
    replies: Vec<Reply>,
}

pub fn write(
    options: &NdpProbeArgs,
    vlan: Option<VlanInfo>,
    probe: &NdpProbe,
    report: &NdpReport,
    close_error: Option<&io::Error>,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let status = neighbor_status_name(report.status());
    let header = ProbeHeader {
        operation: "ndp_probe",
        status,
        evidence: neighbor_evidence(report.status(), report.has_conflicting_identities()),
        interface: &options.interface,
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
        |scope, outcome, output| {
            let summary = report.summary();
            writeln!(
                output,
                "NDP probe: {} on {}  status: {status}  completion: {}  stop: {}",
                probe.target(),
                scope.name().escape_debug(),
                report_common::completion_name(outcome),
                report_common::stop_name(summary.stop_reason())
            )
            .map_err(Error::Output)?;
            scope.write_text(output)?;
            for observation in report.observations() {
                writeln!(
                    output,
                    "Reply: {} from {}  expected match: {}",
                    format_mac(observation.mac().bytes()),
                    observation.source_ip(),
                    expected_match_label(
                        probe
                            .expected()
                            .map(|expected| expected == observation.mac())
                    )
                )
                .map_err(Error::Output)?;
            }
            writeln!(
                output,
                "Conflicting identities: {}; unmatched packets: {}",
                report.has_conflicting_identities(),
                report.unmatched_packets()
            )
            .map_err(Error::Output)?;
            report_common::write_text_quality(summary, close_error, output)
        },
        || {
            let replies = map_entries(report.observations(), |observation| {
                Ok(Reply {
                    mac: format_mac(observation.mac().bytes()),
                    source_ip: observation.source_ip(),
                    matches_expected: probe
                        .expected()
                        .map(|expected| expected == observation.mac()),
                    frame: CapturedFrameView::new(observation.frame())?,
                })
            })?;
            Ok((
                Scope {
                    source_ip: probe.source_ip(),
                    source_prefix_len: probe.prefix_len(),
                    source_mac: format_mac(probe.source_mac().bytes()),
                    target: probe.target(),
                    expected_mac: probe.expected().map(|mac| format_mac(mac.bytes())),
                },
                Body {
                    conflicting_identities: report.has_conflicting_identities(),
                    unmatched_packets: report.unmatched_packets(),
                    authenticated: false,
                    replies,
                },
            ))
        },
    )
}
