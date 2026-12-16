//! Preserve received LLDP and CDP identity bytes and hold times

use std::io::{self, Write};

use l2_active::{
    Limits,
    discovery::{DiscoveryDisposition, DiscoveryProtocol, DiscoveryReport, DiscoveryStatus},
};
use l2_active_linux::{InterfaceSelector, VlanInfo};
use serde::Serialize;

use super::collection::{Collection, Context, Diagnostics, FrameView, Operation};
use crate::{
    ActiveOutcome, Error, MacText, OutputFormat,
    report_common::{Evidence, SendMode, frame_hex},
};

#[derive(Serialize)]
struct Observation {
    protocol: &'static str,
    source_mac: MacText,
    destination_mac: MacText,
    disposition: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    unsupported_version: Option<u8>,
    advertised_hold_seconds: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    capabilities_raw: Option<u32>,
    device_hex: Option<String>,
    port_hex: Option<String>,
    #[serde(flatten)]
    frame: FrameView,
}

#[derive(Serialize)]
struct Details {
    unmatched_packets: u32,
}

#[derive(Serialize)]
struct CdpProbeDetails {
    unmatched_packets: u32,
    advertised_device_hex: String,
    advertised_port_hex: String,
    advertisements_sent: u32,
    response_advertisements: usize,
}

#[derive(Serialize)]
struct CdpLoadDetails {
    unmatched_packets: u32,
    advertised_device_prefix_hex: String,
    advertised_port_hex: String,
    requested_identities: u8,
    advertisements_sent: u32,
    response_advertisements: usize,
}

fn cdp_response_count(report: &DiscoveryReport) -> usize {
    report
        .observations()
        .iter()
        .filter(|item| {
            item.protocol() == DiscoveryProtocol::Cdp
                && item.disposition() == DiscoveryDisposition::Advertisement
        })
        .count()
}

fn write_cdp_active<D: Serialize>(
    context: &Context<'_>,
    operation: Operation,
    report: &DiscoveryReport,
    details: D,
    expected_sends: u32,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    Collection {
        operation,
        interface: context.interface,
        vlan: context.vlan,
        limits: context.limits,
        summary: report.summary(),
        observations: render_observations(report)?,
        details,
        close_error: context.close_error,
        diagnostics: Diagnostics::CodesOnly,
        send_mode: SendMode::Burst(expected_sends),
    }
    .write(format, output)
}

pub fn write_cdp_load_probe(
    context: &Context<'_>,
    probe: &l2_active::discovery::CdpLoadProbe,
    report: &DiscoveryReport,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let sent = report.summary().sent_packets();
    let expected = u32::from(probe.identity_count());
    let details = CdpLoadDetails {
        unmatched_packets: report.unmatched_packets(),
        advertised_device_prefix_hex: frame_hex(probe.device_prefix())?,
        advertised_port_hex: frame_hex(probe.port())?,
        requested_identities: probe.identity_count(),
        advertisements_sent: sent,
        response_advertisements: cdp_response_count(report),
    };
    write_cdp_active(
        context,
        Operation {
            name: "cdp_load",
            status: if sent == expected {
                "sequence_submitted"
            } else {
                "transmission_incomplete"
            },
            evidence: Evidence::Inconclusive,
            limitation: "Kernel submission proves only that the bounded distinct CDP advertisements entered the selected interface; it does not prove physical delivery, neighbor-table installation, capacity pressure, eviction, or denial of service without independent switch control-plane evidence",
        },
        report,
        details,
        expected,
        format,
        output,
    )
}

pub fn write_cdp_probe(
    context: &Context<'_>,
    probe: &l2_active::discovery::CdpAdvertiseProbe,
    report: &DiscoveryReport,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let sent = report.summary().sent_packets();
    let expected = u32::from(l2_active::discovery::CDP_PROBE_SENDS);
    let details = CdpProbeDetails {
        unmatched_packets: report.unmatched_packets(),
        advertised_device_hex: frame_hex(probe.device())?,
        advertised_port_hex: frame_hex(probe.port())?,
        advertisements_sent: sent,
        response_advertisements: cdp_response_count(report),
    };
    write_cdp_active(
        context,
        Operation {
            name: "cdp_advertise",
            status: if sent == expected {
                "advertisement_submitted"
            } else {
                "transmission_incomplete"
            },
            evidence: Evidence::Inconclusive,
            limitation: "Socket acceptance does not prove physical delivery or neighbor-table installation; any received CDP identity is an unauthenticated peer claim and silence is not an acceptance verdict",
        },
        report,
        details,
        expected,
        format,
        output,
    )
}

pub fn write(
    interface: &InterfaceSelector,
    vlan: Option<VlanInfo>,
    limits: Limits,
    report: &DiscoveryReport,
    close_error: Option<&io::Error>,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let observations = render_observations(report)?;
    let interpretation_complete = report.observations().iter().all(|item| {
        matches!(
            item.disposition(),
            DiscoveryDisposition::Advertisement | DiscoveryDisposition::Withdrawal
        )
    });
    let (status, evidence) = match report.status() {
        DiscoveryStatus::Observed => (
            "observed",
            if interpretation_complete {
                Evidence::Observed
            } else {
                Evidence::Inconclusive
            },
        ),
        DiscoveryStatus::Malformed => ("malformed", Evidence::Inconclusive),
        DiscoveryStatus::Inconclusive => ("inconclusive", Evidence::Inconclusive),
    };
    Collection {
        operation: Operation { name: "discovery_observe", status, evidence,
            limitation: "LLDP/CDP claims and hold times are unauthenticated; withdrawals do not prove absence, and silence does not prove isolation or physical multicast visibility" },
        interface, vlan, limits, summary: report.summary(), observations,
        details: Details { unmatched_packets: report.unmatched_packets() }, close_error,
        diagnostics: Diagnostics::Detailed,
        send_mode: SendMode::Listen,
    }.write(format, output)
}

fn render_observations(report: &DiscoveryReport) -> Result<Vec<Observation>, Error> {
    let mut observations = Vec::new();
    observations
        .try_reserve_exact(report.observations().len())
        .map_err(|_| Error::Allocation)?;
    for item in report.observations() {
        let identity = item.identity();
        observations.push(Observation {
            protocol: match item.protocol() {
                DiscoveryProtocol::Lldp => "lldp",
                DiscoveryProtocol::Cdp => "cdp",
            },
            source_mac: MacText(item.source_mac()),
            destination_mac: MacText(item.destination_mac()),
            disposition: match item.disposition() {
                DiscoveryDisposition::Advertisement => "advertisement",
                DiscoveryDisposition::Withdrawal => "withdrawal",
                DiscoveryDisposition::Malformed => "malformed",
                DiscoveryDisposition::Unsupported => "unsupported",
                DiscoveryDisposition::LimitExceeded => "parser_limit",
            },
            unsupported_version: item.unsupported_version(),
            advertised_hold_seconds: item.hold_seconds(),
            capabilities_raw: item.capabilities_raw(),
            device_hex: identity
                .map(|identity| frame_hex(identity.device()))
                .transpose()?,
            port_hex: identity
                .map(|identity| frame_hex(identity.port()))
                .transpose()?,
            frame: FrameView::new(item.frame())?,
        });
    }
    Ok(observations)
}
