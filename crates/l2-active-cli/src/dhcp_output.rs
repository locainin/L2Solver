//! Present observed DHCP offers with their original frame and collection quality

#[cfg(test)]
#[path = "../tests/cli/dhcp_output.rs"]
mod tests;

use std::{
    io::{self, Write},
    net::Ipv4Addr,
};

use l2_active::dhcp::{DhcpProbe, DhcpReport, DhcpStatus};
use l2_active_linux::VlanInfo;
use serde::Serialize;

use super::{
    ActiveOutcome, DhcpProbeArgs, Error, OutputFormat, format_mac,
    report_common::{
        self, CapturedFrameView, Evidence, ProbeHeader, SendMode, expected_match_label, map_entries,
    },
};

const LIMITATION: &str = "DHCP offers and server identifiers are unauthenticated claims; a matching offer does not establish freshness or protection, and silence is inconclusive";

#[derive(Serialize)]
struct Scope<'a> {
    source_mac: String,
    transaction_id: u32,
    expected_servers: Option<&'a [Ipv4Addr]>,
}

#[derive(Serialize)]
struct Offer {
    server_identifier: Ipv4Addr,
    offered_address: Ipv4Addr,
    lease_seconds: u32,
    source_mac: String,
    source_ip: Ipv4Addr,
    relay_ip: Ipv4Addr,
    udp_checksum_present: bool,
    matches_expected: Option<bool>,
    #[serde(flatten)]
    frame: CapturedFrameView,
}

#[derive(Serialize)]
struct Body {
    authenticated: bool,
    offers: Vec<Offer>,
}

pub fn write(
    options: &DhcpProbeArgs,
    vlan: Option<VlanInfo>,
    probe: &DhcpProbe,
    report: &DhcpReport,
    close_error: Option<&io::Error>,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let status = status_name(report.status());
    let header = ProbeHeader {
        operation: "dhcp_probe",
        status,
        evidence: match report.status() {
            DhcpStatus::Observed => Evidence::Observed,
            DhcpStatus::UnexpectedServer => Evidence::Findings,
            DhcpStatus::Inconclusive => Evidence::Inconclusive,
        },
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
            report_common::write_probe_header(
                "DHCP probe",
                scope,
                status,
                outcome,
                report.summary(),
                output,
            )?;
            for offer in report.observations() {
                writeln!(
                    output,
                    "Offer: server {}  address {}  lease {}s  expected: {}",
                    offer.server_identifier(),
                    offer.offered_address(),
                    offer.lease_seconds(),
                    expected_match_label(report.expected_match(offer.server_identifier()))
                )
                .map_err(Error::Output)?;
            }
            report_common::write_text_quality(report.summary(), close_error, output)
        },
        || {
            let offers = map_entries(report.observations(), |observation| {
                Ok(Offer {
                    server_identifier: observation.server_identifier(),
                    offered_address: observation.offered_address(),
                    lease_seconds: observation.lease_seconds(),
                    source_mac: format_mac(observation.source_mac().bytes()),
                    source_ip: observation.source_ip(),
                    relay_ip: observation.relay_ip(),
                    udp_checksum_present: observation.udp_checksum_present(),
                    matches_expected: report.expected_match(observation.server_identifier()),
                    frame: CapturedFrameView::new(observation.frame())?,
                })
            })?;
            Ok((
                Scope {
                    source_mac: format_mac(probe.source_mac().bytes()),
                    transaction_id: probe.transaction().get(),
                    expected_servers: (!options.expected_server.is_empty())
                        .then_some(options.expected_server.as_slice()),
                },
                Body {
                    authenticated: false,
                    offers,
                },
            ))
        },
    )
}

const fn status_name(status: DhcpStatus) -> &'static str {
    match status {
        DhcpStatus::Observed => "observed",
        DhcpStatus::UnexpectedServer => "unexpected_server",
        DhcpStatus::Inconclusive => "inconclusive",
    }
}
