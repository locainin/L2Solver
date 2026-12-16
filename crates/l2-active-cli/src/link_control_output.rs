//! Render link-control evidence without disclosing raw control frames

use std::io::{self, Write};

use l2_active_linux::VlanInfo;
use serde::Serialize;

use crate::{
    ActiveOutcome, Error, LacpArgs, OutputFormat, PagpArgs, UdldArgs, format_mac,
    report_common::{self, Evidence, ProbeHeader, SendMode, map_entries},
};

#[derive(Serialize)]
struct Participant {
    system: String,
    system_priority: u16,
    key: u16,
    port_priority: u16,
    port: u16,
    state: u8,
}

#[derive(Serialize)]
struct LacpScope {
    source_mac: String,
    actor: Participant,
    partner: Participant,
    collector_max_delay: u16,
}

#[derive(Serialize)]
struct LacpPeer {
    source_mac: String,
    actor: Participant,
    partner: Participant,
    collector_max_delay: u16,
    captured_bytes: usize,
    original_bytes: u32,
}

#[derive(Serialize)]
struct PagpParticipantView {
    device_id: String,
    learn_capability: &'static str,
    port_priority: u8,
    sent_port_ifindex: u32,
    group_capability: u32,
    group_ifindex: u32,
}

#[derive(Serialize)]
struct PagpScope {
    source_mac: String,
    flags: u8,
    local: PagpParticipantView,
    partner: Option<PagpParticipantView>,
    partner_count: u16,
}

#[derive(Serialize)]
struct PagpPeer {
    source_mac: String,
    flags: u8,
    local: PagpParticipantView,
    partner: Option<PagpParticipantView>,
    partner_count: u16,
    captured_bytes: usize,
    original_bytes: u32,
}

#[derive(Serialize)]
struct UdldIdentityView {
    device: String,
    port: String,
}

#[derive(Serialize)]
struct UdldScope {
    source_mac: String,
    opcode: &'static str,
    flags: u8,
    local: UdldIdentityView,
    device_name: String,
    echo_peer: Option<UdldIdentityView>,
    message_interval: u8,
    timeout_interval: Option<u8>,
    initial_sequence: u32,
}

#[derive(Serialize)]
struct UdldPeer {
    source_mac: String,
    opcode: &'static str,
    flags: u8,
    identity: UdldIdentityView,
    echo_identity: Option<UdldIdentityView>,
    message_interval: u8,
    timeout_interval: Option<u8>,
    sequence: Option<u32>,
    captured_bytes: usize,
    original_bytes: u32,
}

#[derive(Serialize)]
struct Body<T> {
    peer_claims: Vec<T>,
    unmatched_packets: u32,
}

pub fn write_lacp(
    options: &LacpArgs,
    vlan: Option<VlanInfo>,
    probe: &l2_active::lacp::LacpProbe,
    report: &l2_active::lacp::LacpReport,
    close_error: Option<&io::Error>,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let observed = !report.observations().is_empty();
    let status = if observed {
        "peer_lacp_observed"
    } else {
        "inconclusive"
    };
    let header = ProbeHeader {
        operation: "lacp_assess",
        status,
        evidence: evidence(observed),
        interface: &options.interface,
        vlan,
        limits: probe.limits(),
        summary: report.summary(),
        send_mode: SendMode::Burst(u32::from(probe.repetitions().get())),
        close_error,
        limitation: "LACP claims are unauthenticated; a peer LACPDU proves protocol visibility but not bundle formation, forwarding membership, guard enforcement, or durable operational state",
    };
    report_common::write_probe(
        &header,
        format,
        output,
        |scope, outcome, output| {
            report_common::write_probe_header(
                "LACP assessment",
                scope,
                status,
                outcome,
                report.summary(),
                output,
            )?;
            writeln!(
                output,
                "Peer LACPDUs: {}; unmatched packets: {}",
                report.observations().len(),
                report.unmatched_packets()
            )
            .map_err(Error::Output)?;
            report_common::write_text_quality(report.summary(), close_error, output)
        },
        || {
            let peers = map_entries(report.observations(), |item| {
                let claim = item.claim();
                Ok(LacpPeer {
                    source_mac: format_mac(claim.source_mac().bytes()),
                    actor: lacp_participant(claim.actor()),
                    partner: lacp_participant(claim.partner()),
                    collector_max_delay: claim.collector_max_delay(),
                    captured_bytes: item.frame().captured_len(),
                    original_bytes: item.frame().metadata().original_len(),
                })
            })?;
            Ok((
                LacpScope {
                    source_mac: format_mac(probe.source_mac().bytes()),
                    actor: lacp_participant(probe.actor()),
                    partner: lacp_participant(probe.partner()),
                    collector_max_delay: probe.collector_max_delay(),
                },
                Body {
                    peer_claims: peers,
                    unmatched_packets: report.unmatched_packets(),
                },
            ))
        },
    )
}

pub fn write_pagp(
    options: &PagpArgs,
    vlan: Option<VlanInfo>,
    probe: &l2_active::pagp::PagpProbe,
    report: &l2_active::pagp::PagpReport,
    close_error: Option<&io::Error>,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let observed = !report.observations().is_empty();
    let status = if observed {
        "peer_pagp_observed"
    } else {
        "inconclusive"
    };
    let header = ProbeHeader {
        operation: "pagp_assess",
        status,
        evidence: evidence(observed),
        interface: &options.interface,
        vlan,
        limits: probe.limits(),
        summary: report.summary(),
        send_mode: SendMode::Burst(u32::from(probe.repetitions().get())),
        close_error,
        limitation: "PAgP claims are unauthenticated; a correlated peer information PDU proves visibility but not channel formation, forwarding membership, consistency enforcement, or durable operational state",
    };
    report_common::write_probe(
        &header,
        format,
        output,
        |scope, outcome, output| {
            report_common::write_probe_header(
                "PAgP assessment",
                scope,
                status,
                outcome,
                report.summary(),
                output,
            )?;
            writeln!(
                output,
                "Peer PAgP claims: {}; unmatched packets: {}",
                report.observations().len(),
                report.unmatched_packets()
            )
            .map_err(Error::Output)?;
            report_common::write_text_quality(report.summary(), close_error, output)
        },
        || {
            let peers = map_entries(report.observations(), |item| {
                let claim = item.claim();
                Ok(PagpPeer {
                    source_mac: format_mac(claim.source_mac().bytes()),
                    flags: claim.flags().raw(),
                    local: pagp_participant(claim.local()),
                    partner: claim.partner().map(pagp_participant),
                    partner_count: claim.partner_count(),
                    captured_bytes: item.frame().captured_len(),
                    original_bytes: item.frame().metadata().original_len(),
                })
            })?;
            Ok((
                PagpScope {
                    source_mac: format_mac(probe.source_mac().bytes()),
                    flags: probe.flags().raw(),
                    local: pagp_participant(probe.local()),
                    partner: probe.partner().map(pagp_participant),
                    partner_count: probe.partner_count(),
                },
                Body {
                    peer_claims: peers,
                    unmatched_packets: report.unmatched_packets(),
                },
            ))
        },
    )
}

pub fn write_udld(
    options: &UdldArgs,
    vlan: Option<VlanInfo>,
    probe: &l2_active::udld::UdldProbe,
    report: &l2_active::udld::UdldReport,
    close_error: Option<&io::Error>,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let observed = !report.observations().is_empty();
    let status = if observed {
        "peer_echo_observed"
    } else {
        "inconclusive"
    };
    let header = ProbeHeader {
        operation: "udld_assess",
        status,
        evidence: evidence(observed),
        interface: &options.interface,
        vlan,
        limits: probe.limits(),
        summary: report.summary(),
        send_mode: SendMode::Burst(u32::from(probe.repetitions().get())),
        close_error,
        limitation: "A checksummed UDLD peer echo proves exact identity visibility during the bounded window; it does not prove bidirectional forwarding, aggressive-mode enforcement, or persistent port state",
    };
    report_common::write_probe(
        &header,
        format,
        output,
        |scope, outcome, output| {
            report_common::write_probe_header(
                "UDLD assessment",
                scope,
                status,
                outcome,
                report.summary(),
                output,
            )?;
            writeln!(
                output,
                "Correlated UDLD peers: {}; unmatched packets: {}",
                report.observations().len(),
                report.unmatched_packets()
            )
            .map_err(Error::Output)?;
            report_common::write_text_quality(report.summary(), close_error, output)
        },
        || {
            let peers = map_entries(report.observations(), |item| {
                let claim = item.claim();
                Ok(UdldPeer {
                    source_mac: format_mac(claim.source_mac().bytes()),
                    opcode: udld_opcode(claim.opcode()),
                    flags: claim.flags().raw(),
                    identity: udld_identity(claim.identity()),
                    echo_identity: claim.echo_identity().map(udld_identity),
                    message_interval: claim.message_interval().get(),
                    timeout_interval: claim.timeout_interval().map(std::num::NonZeroU8::get),
                    sequence: claim.sequence().map(std::num::NonZeroU32::get),
                    captured_bytes: item.frame().captured_len(),
                    original_bytes: item.frame().metadata().original_len(),
                })
            })?;
            Ok((
                UdldScope {
                    source_mac: format_mac(probe.source_mac().bytes()),
                    opcode: udld_opcode(probe.opcode()),
                    flags: probe.flags().raw(),
                    local: udld_identity(probe.local_identity()),
                    device_name: String::from_utf8_lossy(probe.device_name()).into_owned(),
                    echo_peer: probe.echo_peer().map(udld_identity),
                    message_interval: probe.message_interval().get(),
                    timeout_interval: probe.timeout_interval().map(std::num::NonZeroU8::get),
                    initial_sequence: probe.initial_sequence().get(),
                },
                Body {
                    peer_claims: peers,
                    unmatched_packets: report.unmatched_packets(),
                },
            ))
        },
    )
}

const fn evidence(observed: bool) -> Evidence {
    if observed {
        Evidence::Observed
    } else {
        Evidence::Inconclusive
    }
}

fn lacp_participant(value: l2_active::lacp::LacpParticipant) -> Participant {
    Participant {
        system: format_mac(value.system().bytes()),
        system_priority: value.system_priority(),
        key: value.key(),
        port_priority: value.port_priority(),
        port: value.port(),
        state: value.state().raw(),
    }
}

fn pagp_participant(value: l2_active::pagp::PagpParticipant) -> PagpParticipantView {
    PagpParticipantView {
        device_id: format_mac(value.device_id().bytes()),
        learn_capability: match value.learn_capability() {
            l2_active::pagp::PagpLearnCapability::SourceBased => "source_based",
            l2_active::pagp::PagpLearnCapability::Arbitrary => "arbitrary",
        },
        port_priority: value.port_priority(),
        sent_port_ifindex: value.sent_port_ifindex(),
        group_capability: value.group_capability(),
        group_ifindex: value.group_ifindex(),
    }
}

fn udld_identity(value: &l2_active::udld::UdldIdentity) -> UdldIdentityView {
    UdldIdentityView {
        device: String::from_utf8_lossy(value.device()).into_owned(),
        port: String::from_utf8_lossy(value.port()).into_owned(),
    }
}

const fn udld_opcode(value: l2_active::udld::UdldOpcode) -> &'static str {
    match value {
        l2_active::udld::UdldOpcode::Probe => "probe",
        l2_active::udld::UdldOpcode::Echo => "echo",
    }
}
