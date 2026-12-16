//! Present captured EAP Requests without claiming authentication or causation

#[cfg(test)]
#[path = "../tests/cli/dot1x_output.rs"]
mod tests;

use std::io::{self, Write};

use l2_active::dot1x::{Dot1xDestination, Dot1xProbe, Dot1xReport, Dot1xStatus};
use l2_active_linux::VlanInfo;
use serde::Serialize;

use super::{
    ActiveOutcome, Dot1xProbeArgs, Error, OutputFormat, format_mac,
    report_common::{self, CapturedFrameView, Evidence, ProbeHeader, SendMode, map_entries},
};

const LIMITATION: &str = "EAP Requests are unauthenticated and have no transaction binding to Start; they do not prove causation, successful authentication, or port enforcement";

#[derive(Serialize)]
struct Scope {
    source_mac: String,
    dedicated_interface_acknowledged: bool,
}

#[derive(Serialize)]
struct Request {
    source_mac: String,
    destination: &'static str,
    eapol_version: u8,
    identifier: u8,
    #[serde(rename = "request_type")]
    kind: u8,
    #[serde(flatten)]
    frame: CapturedFrameView,
}

#[derive(Serialize)]
struct Malformed {
    reason: String,
    #[serde(flatten)]
    frame: CapturedFrameView,
}

#[derive(Serialize)]
struct Body {
    authenticated: bool,
    requests: Vec<Request>,
    malformed: Vec<Malformed>,
    unrelated_packets: u32,
}

pub fn write(
    options: &Dot1xProbeArgs,
    vlan: Option<VlanInfo>,
    probe: &Dot1xProbe,
    report: &Dot1xReport,
    close_error: Option<&io::Error>,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let status = status_name(report.status());
    let header = ProbeHeader {
        operation: "dot1x_probe",
        status,
        evidence: evidence(report),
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
                "802.1X probe",
                scope,
                status,
                outcome,
                report.summary(),
                output,
            )?;
            for item in report.observations() {
                writeln!(
                    output,
                    "EAP Request: source {}  destination {}  identifier {}  type {}",
                    format_mac(item.source_mac().bytes()),
                    destination(item.destination()),
                    item.identifier(),
                    item.request_type()
                )
                .map_err(Error::Output)?;
            }
            writeln!(
                output,
                "Malformed EAPOL frames: {}; unrelated packets: {}",
                report.malformed().len(),
                report.unrelated_packets()
            )
            .map_err(Error::Output)?;
            report_common::write_text_quality(report.summary(), close_error, output)
        },
        || {
            let requests = map_entries(report.observations(), |item| {
                Ok(Request {
                    source_mac: format_mac(item.source_mac().bytes()),
                    destination: destination(item.destination()),
                    eapol_version: item.version(),
                    identifier: item.identifier(),
                    kind: item.request_type(),
                    frame: CapturedFrameView::new(item.frame())?,
                })
            })?;
            let malformed = map_entries(report.malformed(), |item| {
                Ok(Malformed {
                    reason: format!("{:?}", item.reason()),
                    frame: CapturedFrameView::new(item.frame())?,
                })
            })?;
            Ok((
                Scope {
                    source_mac: format_mac(probe.source_mac().bytes()),
                    dedicated_interface_acknowledged: options.dedicated_interface,
                },
                Body {
                    authenticated: false,
                    requests,
                    malformed,
                    unrelated_packets: report.unrelated_packets(),
                },
            ))
        },
    )
}

fn evidence(report: &Dot1xReport) -> Evidence {
    if report.status() == Dot1xStatus::Observed && report.malformed().is_empty() {
        Evidence::Observed
    } else {
        Evidence::Inconclusive
    }
}

const fn destination(value: Dot1xDestination) -> &'static str {
    match value {
        Dot1xDestination::SelectedInterface => "selected_interface",
        Dot1xDestination::PaeGroup => "pae_group",
    }
}

const fn status_name(value: Dot1xStatus) -> &'static str {
    match value {
        Dot1xStatus::Observed => "observed",
        Dot1xStatus::Inconclusive => "inconclusive",
    }
}
