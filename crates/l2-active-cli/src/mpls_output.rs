//! Present MPLS label observations with opt-in raw evidence

use std::io::Write;

use l2_active::mpls::{
    MplsEvidence, MplsLabel, MplsMalformed, MplsReport, MplsStatus, MplsUnsupported,
};
use serde::Serialize;

use crate::{
    ActiveOutcome, Error, MacText, OutputFormat,
    listen_output::collection::{Collection, Context, Diagnostics, FrameView, Operation},
    report_common::Evidence,
};

#[derive(Serialize)]
struct Label {
    value: u32,
    traffic_class: u8,
    bottom_of_stack: bool,
    ttl: u8,
}

impl From<MplsLabel> for Label {
    fn from(label: MplsLabel) -> Self {
        Self {
            value: label.value(),
            traffic_class: label.traffic_class(),
            bottom_of_stack: label.bottom_of_stack(),
            ttl: label.ttl(),
        }
    }
}

#[derive(Serialize)]
struct Observation {
    #[serde(flatten)]
    evidence: Claim,
    source_mac: Option<MacText>,
    labels: Vec<Label>,
    top_ttl_is_zero: Option<bool>,
    top_label_matches_expectation: Option<bool>,
    captured_bytes_after_stack: Option<usize>,
    #[serde(flatten)]
    frame: FrameView,
}

#[derive(Serialize)]
#[serde(tag = "disposition", rename_all = "snake_case")]
enum Claim {
    Stack,
    Malformed {
        reason: &'static str,
    },
    Unsupported {
        reason: &'static str,
        special_purpose_label: Option<u32>,
    },
}

#[derive(Serialize)]
struct Details {
    expected_top_label: Option<u32>,
    unexpected_top_label: Option<bool>,
    unrelated_packets: u32,
}

#[derive(Serialize)]
struct UdpProbeDetails<'a> {
    labels: &'a [u32],
    source_ip: std::net::Ipv4Addr,
    destination_ip: std::net::Ipv4Addr,
    source_port: u16,
    destination_port: u16,
    destination_mac: MacText,
    unrelated_packets: u32,
}

#[derive(Serialize)]
struct TcpProbeDetails<'a> {
    labels: &'a [u32],
    source_ip: std::net::Ipv4Addr,
    destination_ip: std::net::Ipv4Addr,
    source_port: u16,
    destination_port: u16,
    sequence: u32,
    destination_mac: MacText,
    unrelated_packets: u32,
}

#[derive(Serialize)]
struct IcmpProbeDetails<'a> {
    labels: &'a [u32],
    source_ip: std::net::Ipv4Addr,
    destination_ip: std::net::Ipv4Addr,
    identifier: u16,
    sequence: u16,
    destination_mac: MacText,
    unrelated_packets: u32,
}

pub fn write(
    context: &Context<'_>,
    report: &MplsReport,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let (observations, interpreted) = map_observations(context, report)?;
    let observed = report.status() == MplsStatus::Observed;
    let unexpected = report.has_unexpected_top_label();
    // Uninterpreted candidates cannot establish a negative comparison
    let comparison =
        (report.expected_top_label().is_some() && observed && (interpreted || unexpected))
            .then_some(unexpected);
    let evidence = if !observed || !interpreted {
        Evidence::Inconclusive
    } else if unexpected {
        Evidence::Findings
    } else {
        Evidence::Observed
    };
    Collection {
        operation: Operation {
            name: "mpls_observe",
            status: if observed { "observed" } else { "inconclusive" },
            evidence,
            limitation: "MPLS entries are unauthenticated wire fields; a label mismatch does not prove an LSP, forwarding, isolation, or cause. Custom indicators can make later words data, and captured bytes after the stack may include padding or FCS",
        },
        interface: context.interface,
        vlan: context.vlan,
        limits: context.limits,
        summary: report.summary(),
        observations,
        details: Details {
            expected_top_label: report.expected_top_label(),
            unexpected_top_label: comparison,
            unrelated_packets: report.unrelated_packets(),
        },
        close_error: context.close_error,
        diagnostics: Diagnostics::CodesOnly,
        send_mode: crate::report_common::SendMode::Listen,
    }
    .write(format, output)
}

pub fn write_probe(
    context: &Context<'_>,
    probe: &l2_active::mpls::MplsUdpProbe,
    report: &MplsReport,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    write_active_probe(
        context,
        report,
        "mpls_udp_probe",
        "The probe submits one authenticated UDP canary beneath the selected MPLS stack. Kernel acceptance and MPLS traffic observed during the window do not prove label-switch-path installation, forwarding causality, or remote payload delivery",
        UdpProbeDetails {
            labels: probe.labels(),
            source_ip: probe.source_ip(),
            destination_ip: probe.destination_ip(),
            source_port: probe.source_port().get(),
            destination_port: probe.destination_port().get(),
            destination_mac: MacText(probe.destination_mac().bytes()),
            unrelated_packets: report.unrelated_packets(),
        },
        format,
        output,
    )
}

pub fn write_tcp_probe(
    context: &Context<'_>,
    probe: &l2_active::mpls::MplsTcpSynProbe,
    report: &MplsReport,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    write_active_probe(
        context,
        report,
        "mpls_tcp_syn_probe",
        "The probe submits one minimal TCP SYN beneath the selected MPLS stack. Kernel acceptance and MPLS traffic observed during the window do not prove label-switch-path installation, forwarding causality, TCP reachability, or remote delivery",
        TcpProbeDetails {
            labels: probe.labels(),
            source_ip: probe.source_ip(),
            destination_ip: probe.destination_ip(),
            source_port: probe.source_port().get(),
            destination_port: probe.destination_port().get(),
            sequence: probe.sequence(),
            destination_mac: MacText(probe.destination_mac().bytes()),
            unrelated_packets: report.unrelated_packets(),
        },
        format,
        output,
    )
}

pub fn write_icmp_probe(
    context: &Context<'_>,
    probe: &l2_active::mpls::MplsIcmpEchoProbe,
    report: &MplsReport,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    write_active_probe(
        context,
        report,
        "mpls_icmp_echo_probe",
        "The probe submits one minimal ICMP Echo Request beneath the selected MPLS stack. Kernel acceptance and MPLS traffic observed during the window do not prove label-switch-path installation, forwarding causality, reachability, or remote delivery",
        IcmpProbeDetails {
            labels: probe.labels(),
            source_ip: probe.source_ip(),
            destination_ip: probe.destination_ip(),
            identifier: probe.identifier(),
            sequence: probe.sequence(),
            destination_mac: MacText(probe.destination_mac().bytes()),
            unrelated_packets: report.unrelated_packets(),
        },
        format,
        output,
    )
}

fn write_active_probe<D: Serialize>(
    context: &Context<'_>,
    report: &MplsReport,
    operation: &'static str,
    limitation: &'static str,
    details: D,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let (observations, interpreted) = map_observations(context, report)?;
    let response_observed = report.status() == MplsStatus::Observed && interpreted;
    let submitted =
        report.summary().sent_packets() > 0 && !crate::report_common::has_errors(report.summary());
    Collection {
        operation: Operation {
            name: operation,
            status: if response_observed {
                "mpls_response_observed"
            } else if submitted {
                "probe_submitted"
            } else {
                "inconclusive"
            },
            evidence: if response_observed {
                Evidence::Observed
            } else {
                Evidence::Inconclusive
            },
            limitation,
        },
        interface: context.interface,
        vlan: context.vlan,
        limits: context.limits,
        summary: report.summary(),
        observations,
        details,
        close_error: context.close_error,
        diagnostics: Diagnostics::CodesOnly,
        send_mode: crate::report_common::SendMode::Single,
    }
    .write(format, output)
}

fn map_observations(
    context: &Context<'_>,
    report: &MplsReport,
) -> Result<(Vec<Observation>, bool), Error> {
    let mut observations = Vec::new();
    observations
        .try_reserve_exact(report.observations().len())
        .map_err(|_| Error::Allocation)?;
    let mut interpreted = true;
    for item in report.observations() {
        let evidence = match item.evidence() {
            MplsEvidence::Stack => Claim::Stack,
            MplsEvidence::Malformed(reason) => {
                interpreted = false;
                Claim::Malformed {
                    reason: malformed(reason),
                }
            }
            MplsEvidence::Unsupported(reason) => {
                interpreted = false;
                let (reason, special_purpose_label) = unsupported(reason);
                Claim::Unsupported {
                    reason,
                    special_purpose_label,
                }
            }
        };
        let mut labels = Vec::new();
        labels
            .try_reserve_exact(item.labels().size_hint().1.unwrap_or(16))
            .map_err(|_| Error::Allocation)?;
        labels.extend(item.labels().map(Label::from));
        let top = labels.first();
        let top_label_matches_expectation =
            match (item.evidence(), report.expected_top_label(), top) {
                (MplsEvidence::Stack, Some(expected), Some(label)) => Some(label.value == expected),
                _ => None,
            };
        observations.push(Observation {
            evidence,
            source_mac: item.source_mac().map(|mac| MacText(mac.bytes())),
            top_ttl_is_zero: top.map(|label| label.ttl == 0),
            top_label_matches_expectation,
            captured_bytes_after_stack: item.captured_bytes_after_stack(),
            labels,
            frame: FrameView::for_disclosure(item.frame(), context.disclosure)?,
        });
    }
    Ok((observations, interpreted))
}

const fn malformed(reason: MplsMalformed) -> &'static str {
    match reason {
        MplsMalformed::SourceMac => "source_mac",
        MplsMalformed::TruncatedStack => "truncated_stack",
        MplsMalformed::MissingPayload => "missing_payload",
        MplsMalformed::SpecialPurposeLabel => "special_purpose_label",
    }
}

const fn unsupported(reason: MplsUnsupported) -> (&'static str, Option<u32>) {
    match reason {
        MplsUnsupported::StackDepthLimit => ("stack_depth_limit", None),
        MplsUnsupported::SpecialPurposeLabel(value) => ("special_purpose_label", Some(value)),
    }
}
