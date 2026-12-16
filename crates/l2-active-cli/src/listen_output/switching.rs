//! Present DTP and VTP claims without exposing raw frames by default

use std::{io::Write, net::Ipv4Addr};

use l2_active::switching::{
    dtp::{
        DtpAdministrativeStatus, DtpEvidence, DtpMalformed, DtpOperatingStatus, DtpReport,
        DtpTrunkEncapsulation,
    },
    vtp::{VtpEvidence, VtpMalformed, VtpMessageKind, VtpReport, VtpVlan},
};
use serde::Serialize;

use super::collection::Context;
use crate::report_common::Evidence;
use crate::{ActiveOutcome, Error, MacText, OutputFormat, report_common::frame_hex};

#[cfg(test)]
#[path = "../../tests/switching/renderer.rs"]
mod tests;

#[derive(Serialize)]
#[serde(tag = "disposition", rename_all = "snake_case")]
enum DtpClaim {
    Advertisement {
        source_mac: MacText,
        domain_hex: Option<String>,
        status_raw: Option<u8>,
        operating_status: Option<&'static str>,
        administrative_status: Option<&'static str>,
        trunk_type_raw: Option<u8>,
        operating_encapsulation: Option<&'static str>,
        administrative_encapsulation: Option<&'static str>,
        sender_id: Option<MacText>,
    },
    Malformed {
        reason: &'static str,
    },
    UnsupportedVersion {
        version: u8,
    },
    ParserLimit,
}

type DtpClaims = (
    Vec<super::collection::Observation<DtpClaim>>,
    usize,
    usize,
    usize,
);

#[derive(Serialize)]
#[serde(tag = "disposition", rename_all = "snake_case")]
enum VtpClaim {
    Message {
        source_mac: MacText,
        version: u8,
        domain_hex: String,
        #[serde(flatten)]
        message: VtpKind,
    },
    Malformed {
        reason: &'static str,
    },
    UnsupportedVersion {
        version: u8,
    },
    UnsupportedMessage {
        code: u8,
    },
    ParserLimit,
}

#[derive(Serialize)]
#[serde(tag = "message_type", rename_all = "snake_case")]
enum VtpKind {
    Summary {
        revision: u32,
        followers: u8,
        updater: Ipv4Addr,
    },
    Subset {
        revision: u32,
        sequence: u8,
        vlans: Vec<Vlan>,
    },
    Request {
        start_value: u16,
    },
}

#[derive(Serialize)]
struct Vlan {
    id: u16,
    status: u8,
    #[serde(rename = "vlan_type")]
    media_type: u8,
    mtu: u16,
    said: u32,
    name_hex: String,
}

#[derive(Serialize)]
struct Details {
    unmatched_packets: u32,
}

#[derive(Serialize)]
struct DtpProbeDetails {
    unmatched_packets: u32,
    negotiable_responses: usize,
    advertised_domain_hex: String,
    interval_ms: u128,
    advertisements_sent: u32,
}

#[derive(Serialize)]
struct VtpTransactionDetails {
    unmatched_packets: u32,
    domain_hex: String,
    advertised_revision: u32,
    target_vlan: Option<u16>,
    transaction_frames_sent: u32,
    peer_messages: usize,
}

pub fn write_dtp(
    context: &Context<'_>,
    report: &DtpReport,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let (observations, decoded, _, _) = dtp_claims(context, report)?;
    context.claims(
        "dtp_observe",
        "DTP fields are unauthenticated claims; they do not prove sender identity, actual trunk state, or access enforcement; silence is inconclusive",
        report.summary(),
        Details { unmatched_packets: report.unmatched_packets() },
        observations,
        decoded,
    ).write(format, output)
}

pub fn write_dtp_probe(
    context: &Context<'_>,
    probe: &l2_active::switching::dtp::DtpProbe,
    report: &DtpReport,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let (observations, decoded, negotiable, explicit_non_negotiable) = dtp_claims(context, report)?;
    let (status, evidence) = if negotiable != 0 {
        ("trunk_negotiable", Evidence::Findings)
    } else if explicit_non_negotiable != 0
        && explicit_non_negotiable == decoded
        && decoded == observations.len()
    {
        ("non_negotiable_advertisement_observed", Evidence::Observed)
    } else {
        ("inconclusive", Evidence::Inconclusive)
    };
    context
        .active_claims(
            "dtp_negotiate",
            status,
            evidence,
            "DTP advertisements observed during the probe are unauthenticated and uncorrelated claims; a negotiable state proves exposed negotiation but not end-to-end VLAN reachability, while a non-negotiable advertisement or silence does not prove the probe was rejected",
            report.summary(),
            DtpProbeDetails {
                unmatched_packets: report.unmatched_packets(),
                negotiable_responses: negotiable,
                advertised_domain_hex: frame_hex(probe.domain())?,
                interval_ms: probe.interval().as_millis(),
                advertisements_sent: report.summary().sent_packets(),
            },
            observations,
            u32::from(l2_active::switching::dtp::DTP_PROBE_SENDS),
        )
        .write(format, output)
}

fn dtp_claims(context: &Context<'_>, report: &DtpReport) -> Result<DtpClaims, Error> {
    let mut observations = Vec::new();
    observations
        .try_reserve_exact(report.observations().len())
        .map_err(|_| Error::Allocation)?;
    let mut decoded = 0;
    let mut negotiable = 0;
    let mut explicit_non_negotiable = 0;
    for item in report.observations() {
        // Keep malformed or unsupported candidates visible without treating them as claims
        let evidence = match item.evidence() {
            DtpEvidence::Advertisement(claim) => {
                decoded += 1;
                negotiable += usize::from(dtp_is_negotiable(claim.status()));
                explicit_non_negotiable +=
                    usize::from(dtp_is_explicit_non_negotiable(claim.status()));
                let status = claim.status();
                let trunk_type = claim.trunk_type();
                DtpClaim::Advertisement {
                    source_mac: MacText(claim.source_mac()),
                    // Hex preserves the exact advertised bytes without terminal controls
                    domain_hex: claim.domain().map(frame_hex).transpose()?,
                    status_raw: status.map(l2_active::switching::dtp::DtpStatus::raw),
                    operating_status: status.map(|value| operating_status(value.operating())),
                    administrative_status: status
                        .map(|value| administrative_status(value.administrative())),
                    trunk_type_raw: trunk_type.map(l2_active::switching::dtp::DtpTrunkType::raw),
                    operating_encapsulation: trunk_type
                        .map(|value| encapsulation(value.operating())),
                    administrative_encapsulation: trunk_type
                        .map(|value| encapsulation(value.administrative())),
                    sender_id: claim.sender_id().map(MacText),
                }
            }
            DtpEvidence::Malformed(reason) => DtpClaim::Malformed {
                reason: dtp_malformed(*reason),
            },
            DtpEvidence::UnsupportedVersion(version) => {
                DtpClaim::UnsupportedVersion { version: *version }
            }
            DtpEvidence::LimitExceeded => DtpClaim::ParserLimit,
        };
        observations.push(context.observation(item.frame(), evidence)?);
    }
    Ok((observations, decoded, negotiable, explicit_non_negotiable))
}

fn dtp_is_negotiable(status: Option<l2_active::switching::dtp::DtpStatus>) -> bool {
    status.is_some_and(|value| {
        value.operating() == DtpOperatingStatus::Trunk
            || matches!(
                value.administrative(),
                DtpAdministrativeStatus::On
                    | DtpAdministrativeStatus::Desirable
                    | DtpAdministrativeStatus::Auto
            )
    })
}

fn dtp_is_explicit_non_negotiable(status: Option<l2_active::switching::dtp::DtpStatus>) -> bool {
    status.is_some_and(|value| {
        value.operating() == DtpOperatingStatus::Access
            && value.administrative() == DtpAdministrativeStatus::Off
    })
}

pub fn write_vtp(
    context: &Context<'_>,
    report: &VtpReport,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let (observations, decoded) = vtp_claims(context, report)?;
    context.claims(
        "vtp_observe",
        "VTP fields are unauthenticated claims; digest and summary extensions are not validated, and one subset does not prove a complete VLAN database or enforcement",
        report.summary(),
        Details { unmatched_packets: report.unmatched_packets() },
        observations,
        decoded,
    ).write(format, output)
}

#[expect(
    clippy::too_many_arguments,
    reason = "the renderer receives the complete typed transaction and output context"
)]
pub fn write_vtp_transaction(
    context: &Context<'_>,
    operation: &'static str,
    domain: &[u8],
    revision: u32,
    target_vlan: Option<u16>,
    report: &VtpReport,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let (observations, decoded) = vtp_claims(context, report)?;
    let (status, evidence) = if decoded != 0 {
        ("vtp_activity_observed", Evidence::Observed)
    } else {
        ("inconclusive", Evidence::Inconclusive)
    };
    context
        .active_claims(
            operation,
            status,
            evidence,
            "The helper submitted a digest-consistent Summary followed by the complete typed Subset database; socket acceptance or unrelated VTP traffic does not prove switch installation, deletion, or control-plane convergence",
            report.summary(),
            VtpTransactionDetails {
                unmatched_packets: report.unmatched_packets(),
                domain_hex: frame_hex(domain)?,
                advertised_revision: revision,
                target_vlan,
                transaction_frames_sent: report.summary().sent_packets(),
                peer_messages: decoded,
            },
            observations,
            u32::from(l2_active::switching::vtp::VTP_DATABASE_SENDS),
        )
        .write(format, output)
}

fn vtp_claims(
    context: &Context<'_>,
    report: &VtpReport,
) -> Result<(Vec<super::collection::Observation<VtpClaim>>, usize), Error> {
    let mut observations = Vec::new();
    observations
        .try_reserve_exact(report.observations().len())
        .map_err(|_| Error::Allocation)?;
    let mut decoded = 0;
    for item in report.observations() {
        // Summary digest and unknown extensions remain outside structured output
        let evidence = match item.evidence() {
            VtpEvidence::Message(claim) => {
                decoded += 1;
                VtpClaim::Message {
                    source_mac: MacText(claim.source_mac()),
                    version: claim.version(),
                    domain_hex: frame_hex(claim.domain())?,
                    message: vtp_kind(claim.kind())?,
                }
            }
            VtpEvidence::Malformed(reason) => VtpClaim::Malformed {
                reason: vtp_malformed(*reason),
            },
            VtpEvidence::UnsupportedVersion(version) => {
                VtpClaim::UnsupportedVersion { version: *version }
            }
            VtpEvidence::UnsupportedMessage(code) => VtpClaim::UnsupportedMessage { code: *code },
            VtpEvidence::LimitExceeded => VtpClaim::ParserLimit,
        };
        observations.push(context.observation(item.frame(), evidence)?);
    }
    Ok((observations, decoded))
}

fn vtp_kind(kind: &VtpMessageKind) -> Result<VtpKind, Error> {
    Ok(match kind {
        VtpMessageKind::Summary {
            revision,
            followers,
            updater,
        } => VtpKind::Summary {
            revision: *revision,
            followers: *followers,
            updater: *updater,
        },
        VtpMessageKind::Subset {
            revision,
            sequence,
            vlans,
        } => {
            // Report only VLAN records carried in this one subset message
            let mut items = Vec::new();
            items
                .try_reserve_exact(vlans.len())
                .map_err(|_| Error::Allocation)?;
            for vlan in vlans {
                items.push(vlan_view(vlan)?);
            }
            VtpKind::Subset {
                revision: *revision,
                sequence: *sequence,
                vlans: items,
            }
        }
        VtpMessageKind::Request { start_value } => VtpKind::Request {
            start_value: *start_value,
        },
    })
}

fn vlan_view(vlan: &VtpVlan) -> Result<Vlan, Error> {
    Ok(Vlan {
        id: vlan.id(),
        status: vlan.status(),
        media_type: vlan.vlan_type(),
        mtu: vlan.mtu(),
        said: vlan.said(),
        name_hex: frame_hex(vlan.name())?,
    })
}

const fn dtp_malformed(reason: DtpMalformed) -> &'static str {
    match reason {
        DtpMalformed::Ethernet => "ethernet",
        DtpMalformed::SourceMac => "source_mac",
        DtpMalformed::Protocol => "protocol",
    }
}

const fn vtp_malformed(reason: VtpMalformed) -> &'static str {
    match reason {
        VtpMalformed::Ethernet => "ethernet",
        VtpMalformed::SourceMac => "source_mac",
        VtpMalformed::Protocol => "protocol",
    }
}

const fn operating_status(value: DtpOperatingStatus) -> &'static str {
    match value {
        DtpOperatingStatus::Access => "access",
        DtpOperatingStatus::Trunk => "trunk",
    }
}

const fn administrative_status(value: DtpAdministrativeStatus) -> &'static str {
    match value {
        DtpAdministrativeStatus::On => "on",
        DtpAdministrativeStatus::Off => "off",
        DtpAdministrativeStatus::Desirable => "desirable",
        DtpAdministrativeStatus::Auto => "auto",
        DtpAdministrativeStatus::Other(_) => "other",
    }
}

const fn encapsulation(value: DtpTrunkEncapsulation) -> &'static str {
    match value {
        DtpTrunkEncapsulation::Negotiated => "negotiated",
        DtpTrunkEncapsulation::Native => "native",
        DtpTrunkEncapsulation::Isl => "isl",
        DtpTrunkEncapsulation::Dot1q => "dot1q",
        DtpTrunkEncapsulation::Other(_) => "other",
    }
}
