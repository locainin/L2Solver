//! Render extended first-hop evidence without exposing authentication material

use std::{io, io::Write, net::IpAddr};

use l2_active::first_hop::{
    glbp::{GlbpAuthPosture, GlbpGatewayState, GlbpProbe, GlbpReport},
    hsrp::{HsrpAdvertisementProbe, HsrpEvidence, HsrpReport},
    vrrp::{VrrpProbeReport, VrrpV3Probe},
};
use l2_active_linux::VlanInfo;
use serde::Serialize;

use crate::{
    ActiveOutcome, Error, GlbpAdvertiseArgs, HsrpAdvertiseArgs, OutputFormat, VrrpAdvertiseArgs,
    format_mac,
    report_common::{self, Evidence, ProbeHeader, SendMode},
};

#[derive(Serialize)]
struct HsrpScope {
    source_mac: String,
    source_ip: std::net::Ipv4Addr,
    virtual_ip: std::net::Ipv4Addr,
    group: u8,
    priority: u8,
    opcode: &'static str,
    state: &'static str,
}

#[derive(Serialize)]
struct HsrpBody {
    peer_advertisements: usize,
    malformed_candidates: usize,
    unmatched_packets: u32,
}

pub fn write_hsrp(
    options: &HsrpAdvertiseArgs,
    vlan: Option<VlanInfo>,
    probe: &HsrpAdvertisementProbe,
    report: &HsrpReport,
    close_error: Option<&io::Error>,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let peers = report
        .observations()
        .iter()
        .filter(|item| matches!(item.evidence(), HsrpEvidence::Advertisement(_)))
        .count();
    let malformed = report.observations().len().saturating_sub(peers);
    let observed = peers != 0;
    let header = ProbeHeader {
        operation: "hsrp_advertise",
        status: if observed {
            "peer_advertisement_observed"
        } else {
            "inconclusive"
        },
        evidence: evidence(observed),
        interface: &options.interface,
        vlan,
        limits: probe.limits(),
        summary: report.summary(),
        send_mode: SendMode::BurstOrObservation(u32::from(probe.repetitions().get())),
        close_error,
        limitation: "HSRPv1 messages and authentication fields are unauthenticated claims; peer traffic proves protocol visibility but not election ownership, forwarding, or a durable state transition",
    };
    report_common::write_probe(
        &header,
        format,
        output,
        |scope, outcome, output| {
            report_common::write_probe_header(
                "HSRP advertisement assessment",
                scope,
                header.status,
                outcome,
                report.summary(),
                output,
            )?;
            writeln!(
                output,
                "Peer advertisements: {peers}; malformed candidates: {malformed}"
            )
            .map_err(Error::Output)?;
            report_common::write_text_quality(report.summary(), close_error, output)
        },
        || {
            let profile = probe.profile();
            Ok((
                HsrpScope {
                    source_mac: format_mac(probe.source_mac().bytes()),
                    source_ip: probe.source_ip(),
                    virtual_ip: profile.virtual_ip(),
                    group: profile.group(),
                    priority: profile.priority(),
                    opcode: hsrp_opcode(profile.opcode()),
                    state: hsrp_state(profile.state()),
                },
                HsrpBody {
                    peer_advertisements: peers,
                    malformed_candidates: malformed,
                    unmatched_packets: report.unmatched_packets(),
                },
            ))
        },
    )
}

#[derive(Serialize)]
struct VrrpScope {
    family: &'static str,
    source_ip: IpAddr,
    virtual_addresses: Vec<IpAddr>,
    virtual_source_mac: String,
    vrid: u8,
    priority: u8,
    interval_centiseconds: u16,
}

#[derive(Serialize)]
struct VrrpBody {
    peer_advertisements: u32,
}

pub fn write_vrrp(
    options: &VrrpAdvertiseArgs,
    vlan: Option<VlanInfo>,
    probe: &VrrpV3Probe,
    report: &VrrpProbeReport,
    close_error: Option<&io::Error>,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let observed = report.peer_advertisements() != 0;
    let header = ProbeHeader {
        operation: "vrrp_v3_advertise",
        status: if observed {
            "peer_advertisement_observed"
        } else {
            "inconclusive"
        },
        evidence: evidence(observed),
        interface: &options.interface,
        vlan,
        limits: probe.limits(),
        summary: report.summary(),
        send_mode: SendMode::BurstOrObservation(u32::from(probe.repetitions().get())),
        close_error,
        limitation: "VRRPv3 advertisements are unauthenticated; a checksum-valid peer response proves protocol visibility but not master election, failover, forwarding ownership, or durable state",
    };
    report_common::write_probe(
        &header,
        format,
        output,
        |scope, outcome, output| {
            report_common::write_probe_header(
                "VRRPv3 advertisement assessment",
                scope,
                header.status,
                outcome,
                report.summary(),
                output,
            )?;
            writeln!(
                output,
                "Peer advertisements: {}",
                report.peer_advertisements()
            )
            .map_err(Error::Output)?;
            report_common::write_text_quality(report.summary(), close_error, output)
        },
        || {
            let (family, source_ip, virtual_addresses) =
                if let Some((source, addresses)) = probe.ipv4_scope() {
                    let mut mapped = Vec::new();
                    mapped
                        .try_reserve_exact(addresses.len())
                        .map_err(|_| Error::Allocation)?;
                    mapped.extend(addresses.iter().copied().map(IpAddr::V4));
                    ("ipv4", IpAddr::V4(source), mapped)
                } else if let Some((source, addresses)) = probe.ipv6_scope() {
                    let mut mapped = Vec::new();
                    mapped
                        .try_reserve_exact(addresses.len())
                        .map_err(|_| Error::Allocation)?;
                    mapped.extend(addresses.iter().copied().map(IpAddr::V6));
                    ("ipv6", IpAddr::V6(source), mapped)
                } else {
                    return Err(Error::Encoding(io::Error::other(
                        "VRRPv3 probe has no address family",
                    )));
                };
            Ok((
                VrrpScope {
                    family,
                    source_ip,
                    virtual_addresses,
                    virtual_source_mac: format_mac(probe.source_mac().bytes()),
                    vrid: probe.vrid().get(),
                    priority: probe.priority(),
                    interval_centiseconds: probe.interval_centiseconds().get(),
                },
                VrrpBody {
                    peer_advertisements: report.peer_advertisements(),
                },
            ))
        },
    )
}

#[derive(Serialize)]
struct GlbpScope {
    selected_group: Option<u16>,
    malformed_packets: u32,
    unmatched_packets: u32,
}

#[derive(Serialize)]
struct GlbpClaimView {
    source_mac: String,
    source_ip: std::net::Ipv4Addr,
    group: u16,
    owner_id: String,
    state: &'static str,
    priority: u8,
    virtual_ip: std::net::Ipv4Addr,
    hello_millis: u32,
    hold_millis: u32,
    authentication: &'static str,
}

pub fn write_glbp_monitor(
    context: &crate::listen_output::collection::Context<'_>,
    group: Option<u16>,
    report: &GlbpReport,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let observations = report_common::map_entries(report.observations(), |item| {
        context.observation(item.frame(), glbp_claim(item.claim()))
    })?;
    let decoded = observations.len();
    context
        .claims(
            "glbp_observe",
            "GLBP Hello messages are unauthenticated claims; they do not prove sender identity, AVG election, forwarder ownership, or forwarding, and silence is inconclusive",
            report.summary(),
            GlbpScope {
                selected_group: group,
                malformed_packets: report.malformed_packets(),
                unmatched_packets: report.unmatched_packets(),
            },
            observations,
            decoded,
        )
        .write(format, output)
}

#[derive(Serialize)]
struct GlbpProbeScope {
    source_mac: String,
    source_ip: std::net::Ipv4Addr,
    group: u16,
    virtual_ip: std::net::Ipv4Addr,
    state: &'static str,
    priority: u8,
}

#[derive(Serialize)]
struct GlbpProbeBody {
    observations: Vec<GlbpClaimView>,
    malformed_packets: u32,
    unmatched_packets: u32,
}

pub fn write_glbp_probe(
    options: &GlbpAdvertiseArgs,
    vlan: Option<VlanInfo>,
    probe: &GlbpProbe,
    report: &GlbpReport,
    close_error: Option<&io::Error>,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let observed = !report.observations().is_empty();
    let header = ProbeHeader {
        operation: "glbp_advertise",
        status: if observed {
            "peer_hello_observed"
        } else {
            "inconclusive"
        },
        evidence: evidence(observed),
        interface: &options.interface,
        vlan,
        limits: probe.limits(),
        summary: report.summary(),
        send_mode: SendMode::BurstOrObservation(u32::from(probe.repetitions().get())),
        close_error,
        limitation: "GLBP Hello messages are unauthenticated unless a separately configured authentication scheme is verified; a peer Hello proves protocol visibility but not preemption, AVG ownership, forwarder assignment, or forwarding",
    };
    report_common::write_probe(
        &header,
        format,
        output,
        |scope, outcome, output| {
            report_common::write_probe_header(
                "GLBP advertisement assessment",
                scope,
                header.status,
                outcome,
                report.summary(),
                output,
            )?;
            writeln!(
                output,
                "Peer Hellos: {}; malformed packets: {}; unmatched packets: {}",
                report.observations().len(),
                report.malformed_packets(),
                report.unmatched_packets()
            )
            .map_err(Error::Output)?;
            report_common::write_text_quality(report.summary(), close_error, output)
        },
        || {
            let profile = probe.profile();
            let peers = report_common::map_entries(report.observations(), |item| {
                Ok(glbp_claim(item.claim()))
            })?;
            Ok((
                GlbpProbeScope {
                    source_mac: format_mac(probe.source_mac().bytes()),
                    source_ip: probe.source_ip(),
                    group: profile.group(),
                    virtual_ip: profile.virtual_ip(),
                    state: glbp_state(profile.state()),
                    priority: profile.priority(),
                },
                GlbpProbeBody {
                    observations: peers,
                    malformed_packets: report.malformed_packets(),
                    unmatched_packets: report.unmatched_packets(),
                },
            ))
        },
    )
}

fn glbp_claim(claim: &l2_active::first_hop::glbp::GlbpClaim) -> GlbpClaimView {
    let hello = claim.hello();
    GlbpClaimView {
        source_mac: format_mac(claim.source_mac().bytes()),
        source_ip: claim.source_ip(),
        group: hello.group,
        owner_id: format_mac(hello.owner_id),
        state: glbp_state(hello.state),
        priority: hello.priority,
        virtual_ip: hello.virtual_ip,
        hello_millis: hello.hello_millis,
        hold_millis: hello.hold_millis,
        authentication: match hello.authentication {
            GlbpAuthPosture::None => "none",
            GlbpAuthPosture::Plaintext => "plaintext_redacted",
            GlbpAuthPosture::Md5String => "md5_string_redacted",
            GlbpAuthPosture::Md5Chain => "md5_chain_redacted",
        },
    }
}

const fn evidence(observed: bool) -> Evidence {
    if observed {
        Evidence::Observed
    } else {
        Evidence::Inconclusive
    }
}

const fn hsrp_opcode(value: l2_active::first_hop::hsrp::HsrpOpcode) -> &'static str {
    match value {
        l2_active::first_hop::hsrp::HsrpOpcode::Hello => "hello",
        l2_active::first_hop::hsrp::HsrpOpcode::Coup => "coup",
        l2_active::first_hop::hsrp::HsrpOpcode::Resign => "resign",
    }
}

const fn hsrp_state(value: l2_active::first_hop::hsrp::HsrpState) -> &'static str {
    match value {
        l2_active::first_hop::hsrp::HsrpState::Initial => "initial",
        l2_active::first_hop::hsrp::HsrpState::Learn => "learn",
        l2_active::first_hop::hsrp::HsrpState::Listen => "listen",
        l2_active::first_hop::hsrp::HsrpState::Speak => "speak",
        l2_active::first_hop::hsrp::HsrpState::Standby => "standby",
        l2_active::first_hop::hsrp::HsrpState::Active => "active",
    }
}

const fn glbp_state(value: GlbpGatewayState) -> &'static str {
    match value {
        GlbpGatewayState::Listen => "listen",
        GlbpGatewayState::Speak => "speak",
        GlbpGatewayState::Standby => "standby",
        GlbpGatewayState::Active => "active",
    }
}
