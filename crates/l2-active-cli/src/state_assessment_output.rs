//! Render finite state-assessment transmission evidence without overclaiming device outcomes

use std::io::{self, Write};

use l2_active::{
    RunSummary,
    isl::{IslCanaryProbe, IslReport, IslStatus},
};
use l2_active_linux::VlanInfo;
use serde::Serialize;

use crate::{
    ActiveOutcome, Dhcpv6ShieldArgs, Error, IslCanaryArgs, NeighborOverrideArgs, OutputFormat,
    RaGuardArgs, TaggedArpArgs, format_mac,
    report_common::{self, Evidence, ProbeHeader, SendMode},
};

#[derive(Serialize)]
struct RaGuardScope {
    source_mac: String,
    source_ip: std::net::Ipv6Addr,
    prefix: std::net::Ipv6Addr,
    prefix_len: u8,
    router_lifetime_seconds: u64,
    valid_lifetime_seconds: u64,
    preferred_lifetime_seconds: u64,
}

#[derive(Serialize)]
struct RaGuardBody {
    sequence_frames: u32,
    withdrawal_transmitted: bool,
}

#[derive(Serialize)]
struct TaggedArpScope {
    assessor_mac: String,
    legitimate_owner_mac: String,
    target_mac: String,
    claimed_ip: std::net::Ipv4Addr,
    target_ip: std::net::Ipv4Addr,
    vlan: u16,
}

#[derive(Serialize)]
struct TaggedArpBody {
    sequence_frames: u32,
    restoration_transmitted: bool,
}

#[derive(Serialize)]
struct Dhcpv6ShieldScope {
    message: &'static str,
    transaction: [u8; 3],
    client_duid_bytes: usize,
    iaid: u32,
    server_mac: String,
    server_ip: std::net::Ipv6Addr,
    server_duid_bytes: usize,
    client_mac: String,
    client_ip: std::net::Ipv6Addr,
    offered_address: std::net::Ipv6Addr,
    preferred_lifetime_seconds: u64,
    valid_lifetime_seconds: u64,
}

#[derive(Serialize)]
struct Dhcpv6ShieldBody {
    response_transmitted: bool,
}

#[derive(Serialize)]
struct NeighborOverrideScope {
    observer_mac: String,
    observer_ip: std::net::Ipv6Addr,
    target_ip: std::net::Ipv6Addr,
    claimant_mac: String,
    legitimate_owner_mac: String,
    prefix_len: u8,
}

#[derive(Serialize)]
struct NeighborOverrideBody {
    sequence_frames: u32,
    restoration_transmitted: bool,
}

#[derive(Serialize)]
struct IslCanaryScope {
    source_mac: String,
    destination_mac: String,
    vlan: u16,
    priority: u8,
    port_index: u16,
    dedicated_interface_acknowledged: bool,
}

#[derive(Serialize)]
struct IslCanaryBody {
    authenticated_payload_transmitted: bool,
    observed_envelopes: usize,
    unmatched_packets: u32,
}

pub fn write_ra_guard(
    options: &RaGuardArgs,
    vlan: Option<VlanInfo>,
    plan: &l2_active::router::RaGuardAssessment,
    summary: &RunSummary,
    close_error: Option<&io::Error>,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let complete_sequence = summary.sent_packets() == 3;
    let status = if complete_sequence {
        "sequence_transmitted"
    } else {
        "incomplete"
    };
    let header = ProbeHeader {
        operation: "ra_guard_assess",
        status,
        evidence: if complete_sequence {
            Evidence::Observed
        } else {
            Evidence::Inconclusive
        },
        interface: &options.interface,
        vlan,
        limits: plan.limits(),
        summary,
        send_mode: SendMode::Burst(3),
        close_error,
        limitation: "Kernel acceptance confirms only the bounded standard, extension-header, and withdrawal sequence; it does not prove host receipt or RA Guard enforcement without independent device evidence",
    };
    report_common::write_probe(
        &header,
        format,
        output,
        |scope, outcome, output| {
            report_common::write_probe_header(
                "RA Guard assessment",
                scope,
                status,
                outcome,
                summary,
                output,
            )?;
            writeln!(
                output,
                "Accepted sequence frames: {}; withdrawal transmitted: {}",
                summary.sent_packets(),
                summary.cleanup_transmitted()
            )
            .map_err(Error::Output)?;
            report_common::write_text_quality(summary, close_error, output)
        },
        || {
            Ok((
                RaGuardScope {
                    source_mac: format_mac(plan.source_mac().bytes()),
                    source_ip: plan.source_ip(),
                    prefix: plan.prefix(),
                    prefix_len: plan.prefix_len(),
                    router_lifetime_seconds: plan.router_lifetime().as_secs(),
                    valid_lifetime_seconds: plan.valid_lifetime().as_secs(),
                    preferred_lifetime_seconds: plan.preferred_lifetime().as_secs(),
                },
                RaGuardBody {
                    sequence_frames: summary.sent_packets(),
                    withdrawal_transmitted: summary.cleanup_transmitted(),
                },
            ))
        },
    )
}

pub fn write_tagged_arp(
    options: &TaggedArpArgs,
    vlan: Option<VlanInfo>,
    plan: &l2_active::dot1q::TaggedArpAssessment,
    summary: &RunSummary,
    close_error: Option<&io::Error>,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let complete_sequence = summary.sent_packets() == 2;
    let status = if complete_sequence {
        "sequence_transmitted"
    } else {
        "incomplete"
    };
    let header = ProbeHeader {
        operation: "tagged_arp_assess",
        status,
        evidence: if complete_sequence {
            Evidence::Observed
        } else {
            Evidence::Inconclusive
        },
        interface: &options.interface,
        vlan,
        limits: plan.limits(),
        summary,
        send_mode: SendMode::Burst(2),
        close_error,
        limitation: "Kernel acceptance confirms only the directed tagged claim and mandatory restoration sequence; it does not prove neighbor receipt, cache mutation, forwarding impact, or restoration without independent device evidence",
    };
    report_common::write_probe(
        &header,
        format,
        output,
        |scope, outcome, output| {
            report_common::write_probe_header(
                "Tagged ARP assessment",
                scope,
                status,
                outcome,
                summary,
                output,
            )?;
            writeln!(
                output,
                "Accepted sequence frames: {}; restoration transmitted: {}",
                summary.sent_packets(),
                summary.cleanup_transmitted()
            )
            .map_err(Error::Output)?;
            report_common::write_text_quality(summary, close_error, output)
        },
        || {
            Ok((
                TaggedArpScope {
                    assessor_mac: format_mac(plan.assessor_mac().bytes()),
                    legitimate_owner_mac: format_mac(plan.legitimate_owner_mac().bytes()),
                    target_mac: format_mac(plan.target_mac().bytes()),
                    claimed_ip: plan.claimed_ip(),
                    target_ip: plan.target_ip(),
                    vlan: plan.vlan(),
                },
                TaggedArpBody {
                    sequence_frames: summary.sent_packets(),
                    restoration_transmitted: summary.cleanup_transmitted(),
                },
            ))
        },
    )
}

pub fn write_dhcpv6_shield(
    options: &Dhcpv6ShieldArgs,
    vlan: Option<VlanInfo>,
    plan: &l2_active::dhcpv6::Dhcpv6ShieldAssessment,
    summary: &RunSummary,
    close_error: Option<&io::Error>,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let transmitted = summary.sent_packets() == 1;
    let status = if transmitted {
        "response_transmitted"
    } else {
        "incomplete"
    };
    let header = ProbeHeader {
        operation: "dhcpv6_shield_assess",
        status,
        evidence: if transmitted {
            Evidence::Observed
        } else {
            Evidence::Inconclusive
        },
        interface: &options.interface,
        vlan,
        limits: plan.limits(),
        summary,
        send_mode: SendMode::SendOnly,
        close_error,
        limitation: "Kernel acceptance confirms only one response tied to the selected transaction; it does not prove client receipt, lease installation, DHCPv6 Shield enforcement, or a forwarding change",
    };
    report_common::write_probe(
        &header,
        format,
        output,
        |scope, outcome, output| {
            report_common::write_probe_header(
                "DHCPv6 Shield assessment",
                scope,
                status,
                outcome,
                summary,
                output,
            )?;
            writeln!(output, "Response transmitted: {transmitted}").map_err(Error::Output)?;
            report_common::write_text_quality(summary, close_error, output)
        },
        || {
            Ok((
                Dhcpv6ShieldScope {
                    message: match plan.message() {
                        l2_active::dhcpv6::Dhcpv6ServerMessage::Advertise => "advertise",
                        l2_active::dhcpv6::Dhcpv6ServerMessage::Reply => "reply",
                    },
                    transaction: plan.client().transaction(),
                    client_duid_bytes: plan.client().duid().len(),
                    iaid: plan.client().iaid(),
                    server_mac: format_mac(plan.server_mac().bytes()),
                    server_ip: plan.server_ip(),
                    server_duid_bytes: plan.server_duid().len(),
                    client_mac: format_mac(plan.client_mac().bytes()),
                    client_ip: plan.client_ip(),
                    offered_address: plan.offered_address(),
                    preferred_lifetime_seconds: plan.preferred_lifetime().as_secs(),
                    valid_lifetime_seconds: plan.valid_lifetime().as_secs(),
                },
                Dhcpv6ShieldBody {
                    response_transmitted: transmitted,
                },
            ))
        },
    )
}

pub fn write_neighbor_override(
    options: &NeighborOverrideArgs,
    vlan: Option<VlanInfo>,
    plan: &l2_active::NeighborOverrideAssessment,
    summary: &RunSummary,
    close_error: Option<&io::Error>,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let complete_sequence = summary.sent_packets() == 2;
    let status = if complete_sequence {
        "sequence_transmitted"
    } else {
        "incomplete"
    };
    let header = ProbeHeader {
        operation: "neighbor_override_assess",
        status,
        evidence: if complete_sequence {
            Evidence::Observed
        } else {
            Evidence::Inconclusive
        },
        interface: &options.interface,
        vlan,
        limits: plan.limits(),
        summary,
        send_mode: SendMode::Burst(2),
        close_error,
        limitation: "Kernel acceptance confirms only the directed override and mandatory restoration sequence; it does not prove neighbor receipt, cache mutation, forwarding impact, or restoration without independent endpoint evidence",
    };
    report_common::write_probe(
        &header,
        format,
        output,
        |scope, outcome, output| {
            report_common::write_probe_header(
                "Neighbor override assessment",
                scope,
                status,
                outcome,
                summary,
                output,
            )?;
            writeln!(
                output,
                "Accepted sequence frames: {}; restoration transmitted: {}",
                summary.sent_packets(),
                summary.cleanup_transmitted()
            )
            .map_err(Error::Output)?;
            report_common::write_text_quality(summary, close_error, output)
        },
        || {
            Ok((
                NeighborOverrideScope {
                    observer_mac: format_mac(plan.observer_mac().bytes()),
                    observer_ip: plan.observer_ip(),
                    target_ip: plan.target_ip(),
                    claimant_mac: format_mac(plan.claimant_mac().bytes()),
                    legitimate_owner_mac: format_mac(plan.legitimate_owner_mac().bytes()),
                    prefix_len: plan.prefix_len(),
                },
                NeighborOverrideBody {
                    sequence_frames: summary.sent_packets(),
                    restoration_transmitted: summary.cleanup_transmitted(),
                },
            ))
        },
    )
}

pub fn write_isl_canary(
    options: &IslCanaryArgs,
    vlan: Option<VlanInfo>,
    plan: &IslCanaryProbe,
    report: &IslReport,
    close_error: Option<&io::Error>,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let observed = report.status() == IslStatus::Observed;
    let status = if observed { "observed" } else { "no_response" };
    let header = ProbeHeader {
        operation: "isl_canary_assess",
        status,
        evidence: if observed {
            Evidence::Observed
        } else {
            Evidence::Inconclusive
        },
        interface: &options.interface,
        vlan,
        limits: plan.limits(),
        summary: report.summary(),
        send_mode: SendMode::Single,
        close_error,
        limitation: "The transmitted inner canary is authenticated, but received ISL envelopes are structural peer claims; kernel acceptance and packet visibility do not prove trunk forwarding, VLAN admission, or peer authentication",
    };
    report_common::write_probe(
        &header,
        format,
        output,
        |scope, outcome, output| {
            report_common::write_probe_header(
                "ISL canary assessment",
                scope,
                status,
                outcome,
                report.summary(),
                output,
            )?;
            writeln!(
                output,
                "Authenticated canary transmitted: {}; observed ISL envelopes: {}; unmatched packets: {}",
                report.summary().sent_packets() == 1,
                report.observations().len(),
                report.unmatched_packets(),
            )
            .map_err(Error::Output)?;
            report_common::write_text_quality(report.summary(), close_error, output)
        },
        || {
            Ok((
                IslCanaryScope {
                    source_mac: format_mac(plan.source_mac().bytes()),
                    destination_mac: format_mac(plan.destination_mac().bytes()),
                    vlan: plan.vlan_id(),
                    priority: plan.priority(),
                    port_index: plan.port_index().get(),
                    dedicated_interface_acknowledged: options.dedicated_interface,
                },
                IslCanaryBody {
                    authenticated_payload_transmitted: report.summary().sent_packets() == 1,
                    observed_envelopes: report.observations().len(),
                    unmatched_packets: report.unmatched_packets(),
                },
            ))
        },
    )
}
