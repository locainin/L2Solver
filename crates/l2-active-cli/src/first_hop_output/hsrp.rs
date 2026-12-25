//! Present HSRP claims while keeping authentication bytes out of diagnostics

use std::{io::Write, net::Ipv4Addr};

use l2_active::first_hop::hsrp::{
    HsrpActiveProbe, HsrpEvidence, HsrpMalformed, HsrpOpcode, HsrpReport, HsrpState,
};
use serde::Serialize;

use super::Context;
use crate::{ActiveOutcome, Error, MacText, OutputFormat, report_common::Evidence};

#[derive(Serialize)]
#[serde(tag = "disposition", rename_all = "snake_case")]
enum Claim {
    Advertisement {
        source_mac: MacText,
        source_ip: Ipv4Addr,
        virtual_ip: Ipv4Addr,
        opcode: &'static str,
        state: &'static str,
        group: u8,
        priority: u8,
        hello_seconds: u8,
        hold_seconds: u8,
        udp_checksum_present: bool,
    },
    Malformed {
        reason: &'static str,
    },
    UnsupportedVersion {
        version: u8,
    },
}

#[derive(Serialize)]
struct Details {
    selected_group: Option<u8>,
    unmatched_packets: u32,
}

#[derive(Serialize)]
struct ProbeDetails {
    group: u8,
    source_ip: Ipv4Addr,
    virtual_ip: Ipv4Addr,
    claimed_priority: u8,
    takeover_frames_sent: u32,
    peer_resigns: usize,
    peer_active_or_coup: usize,
    unmatched_packets: u32,
}

pub fn write(
    context: &Context<'_>,
    selected_group: Option<u8>,
    report: &HsrpReport,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let (observations, decoded) = claims(context, report)?;
    context.claims(
        "hsrp_observe",
        "HSRP messages and role claims are unauthenticated; they do not prove sender identity, election, or forwarding, and silence is inconclusive",
        report.summary(),
        Details { selected_group, unmatched_packets: report.unmatched_packets() },
        observations,
        decoded,
    ).write(format, output)
}

pub fn write_probe(
    context: &Context<'_>,
    probe: &HsrpActiveProbe,
    report: &HsrpReport,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let (observations, decoded) = claims(context, report)?;
    let (peer_resigns, peer_active_or_coup) = peer_activity(probe, report);
    let complete_claims = decoded != 0 && decoded == observations.len();
    let (status, evidence) = if peer_resigns != 0 {
        ("peer_resign_observed", Evidence::Observed)
    } else if decoded != 0 {
        (
            "election_activity_observed",
            if complete_claims {
                Evidence::Observed
            } else {
                Evidence::Inconclusive
            },
        )
    } else {
        ("inconclusive", Evidence::Inconclusive)
    };
    context
        .active_claims(
            "hsrp_claim_active",
            status,
            evidence,
            "The probe sends a Coup, an Active Hello from the group virtual MAC, and a gratuitous ARP; a matching nonlocal peer Resign is temporally associated election evidence, but without a baseline transition it does not prove causality or forwarding ownership",
            report.summary(),
            ProbeDetails {
                group: probe.group(),
                source_ip: probe.source_ip(),
                virtual_ip: probe.virtual_ip(),
                claimed_priority: probe.priority(),
                takeover_frames_sent: report.summary().sent_packets(),
                peer_resigns,
                peer_active_or_coup,
                unmatched_packets: report.unmatched_packets(),
            },
            observations,
            u32::from(l2_active::first_hop::hsrp::HSRP_ACTIVE_SENDS),
        )
        .write(format, output)
}

fn claims(
    context: &Context<'_>,
    report: &HsrpReport,
) -> Result<
    (
        Vec<crate::listen_output::collection::Observation<Claim>>,
        usize,
    ),
    Error,
> {
    let mut observations = Vec::new();
    observations
        .try_reserve_exact(report.observations().len())
        .map_err(|_| Error::Allocation)?;
    let mut decoded = 0;
    for item in report.observations() {
        let evidence = match item.evidence() {
            HsrpEvidence::Advertisement(claim) => {
                decoded += 1;
                // Authentication bytes stay out of the structured claim
                Claim::Advertisement {
                    source_mac: MacText(claim.source_mac().bytes()),
                    source_ip: claim.source_ip(),
                    virtual_ip: claim.virtual_ip(),
                    opcode: opcode(claim.opcode()),
                    state: state(claim.state()),
                    group: claim.group(),
                    priority: claim.priority(),
                    hello_seconds: claim.hello_seconds(),
                    hold_seconds: claim.hold_seconds(),
                    udp_checksum_present: claim.udp_checksum_present(),
                }
            }
            HsrpEvidence::Malformed(reason) => Claim::Malformed {
                reason: malformed(*reason),
            },
            HsrpEvidence::UnsupportedVersion(version) => {
                Claim::UnsupportedVersion { version: *version }
            }
        };
        observations.push(context.observation(item.frame(), evidence)?);
    }
    Ok((observations, decoded))
}

fn peer_activity(probe: &HsrpActiveProbe, report: &HsrpReport) -> (usize, usize) {
    let mut resigns = 0;
    let mut active_or_coup = 0;
    for observation in report.observations() {
        let HsrpEvidence::Advertisement(claim) = observation.evidence() else {
            continue;
        };
        // Only count the exact assessed group/VIP, and exclude both local identities used by
        // the takeover sequence so captured egress cannot become its own peer evidence
        if claim.group() != probe.group()
            || claim.virtual_ip() != probe.virtual_ip()
            || claim.source_ip() == probe.source_ip()
            || [probe.source_mac(), probe.virtual_mac()].contains(&claim.source_mac())
        {
            continue;
        }
        resigns += usize::from(claim.opcode() == HsrpOpcode::Resign);
        active_or_coup +=
            usize::from(claim.state() == HsrpState::Active || claim.opcode() == HsrpOpcode::Coup);
    }
    (resigns, active_or_coup)
}

const fn malformed(reason: HsrpMalformed) -> &'static str {
    match reason {
        HsrpMalformed::SourceMac => "source_mac",
        HsrpMalformed::Ipv4 => "ipv4",
        HsrpMalformed::Udp => "udp",
        HsrpMalformed::Protocol => "protocol",
    }
}

pub const fn opcode(value: HsrpOpcode) -> &'static str {
    match value {
        HsrpOpcode::Hello => "hello",
        HsrpOpcode::Coup => "coup",
        HsrpOpcode::Resign => "resign",
    }
}

pub const fn state(value: HsrpState) -> &'static str {
    match value {
        HsrpState::Initial => "initial",
        HsrpState::Learn => "learn",
        HsrpState::Listen => "listen",
        HsrpState::Speak => "speak",
        HsrpState::Standby => "standby",
        HsrpState::Active => "active",
    }
}
