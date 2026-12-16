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

#[derive(Serialize)]
struct CdpRefreshDetails {
    unmatched_packets: u32,
    advertised_device_hex: String,
    advertised_port_hex: String,
    version: u8,
    hold_seconds: u8,
    capabilities: u32,
    advertisements_sent: u32,
    response_advertisements: usize,
}

#[derive(Serialize)]
struct LldpMedDetails {
    unmatched_packets: u32,
    advertised_port_hex: String,
    ttl_seconds: u16,
    application: &'static str,
    tagged: bool,
    vlan: u16,
    priority: u8,
    dscp: u8,
    advertisements_sent: u32,
    peer_med_advertisements: usize,
}

#[derive(Serialize)]
struct DcbxApplicationView {
    priority: u8,
    selector: &'static str,
    protocol: u16,
}

#[derive(Serialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the report preserves independent DCBX capability flags without collapsing evidence"
)]
struct DcbxDetails {
    unmatched_packets: u32,
    advertised_port_hex: String,
    ttl_seconds: u16,
    ets_willing: bool,
    credit_based_shaper: bool,
    max_traffic_classes: u8,
    priority_to_class: [u8; 8],
    class_bandwidth: [u8; 8],
    algorithms: [&'static str; 8],
    pfc_willing: bool,
    macsec_bypass_capable: bool,
    pfc_traffic_classes: u8,
    enabled_priorities: u8,
    applications: Vec<DcbxApplicationView>,
    advertisements_sent: u32,
    matched_peers: usize,
    mismatched_peers: usize,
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
    send_mode: SendMode,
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
        send_mode,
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
        SendMode::Burst(expected),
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
        SendMode::Burst(expected),
        format,
        output,
    )
}

pub fn write_cdp_refresh(
    context: &Context<'_>,
    probe: &l2_active::discovery::CdpRefreshProbe,
    report: &DiscoveryReport,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let advertisement = probe.advertisement();
    let profile = advertisement.profile();
    let responses = cdp_response_count(report);
    let observed = responses != 0;
    write_cdp_active(
        context,
        Operation {
            name: "cdp_refresh_assess",
            status: if observed {
                "peer_cdp_observed"
            } else {
                "inconclusive"
            },
            evidence: if observed {
                Evidence::Observed
            } else {
                Evidence::Inconclusive
            },
            limitation: "A received CDP advertisement proves only packet visibility during the finite refresh window; it does not prove that the assessed device installed, retained, or trusted the advertised neighbor profile",
        },
        report,
        CdpRefreshDetails {
            unmatched_packets: report.unmatched_packets(),
            advertised_device_hex: frame_hex(advertisement.device())?,
            advertised_port_hex: frame_hex(advertisement.port())?,
            version: profile.version(),
            hold_seconds: profile.hold_seconds(),
            capabilities: profile.capabilities(),
            advertisements_sent: report.summary().sent_packets(),
            response_advertisements: responses,
        },
        SendMode::Burst(u32::from(probe.send_count())),
        format,
        output,
    )
}

pub fn write_lldp_med(
    context: &Context<'_>,
    probe: &l2_active::discovery::LldpMedProbe,
    report: &l2_active::discovery::LldpMedReport,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    use l2_active::discovery::{LldpMedApplication, LldpMedAssessmentStatus};
    let (status, evidence) = match report.status() {
        LldpMedAssessmentStatus::PeerMedObserved => ("peer_med_observed", Evidence::Observed),
        LldpMedAssessmentStatus::LldpActivityObserved => {
            ("lldp_activity_observed", Evidence::Observed)
        }
        LldpMedAssessmentStatus::Inconclusive => ("inconclusive", Evidence::Inconclusive),
    };
    let profile = probe.profile();
    let discovery = report.discovery();
    write_cdp_active(
        context,
        Operation {
            name: "lldp_med_assess",
            status,
            evidence,
            limitation: "LLDP-MED policy advertisements and peer capabilities are unauthenticated; peer visibility does not prove policy adoption, VLAN assignment, QoS enforcement, or endpoint behavior",
        },
        discovery,
        LldpMedDetails {
            unmatched_packets: discovery.unmatched_packets(),
            advertised_port_hex: frame_hex(profile.port_id())?,
            ttl_seconds: profile.ttl_seconds(),
            application: match profile.application() {
                LldpMedApplication::Voice => "voice",
                LldpMedApplication::VoiceSignaling => "voice_signaling",
            },
            tagged: profile.tagged(),
            vlan: profile.vlan(),
            priority: profile.priority(),
            dscp: profile.dscp(),
            advertisements_sent: discovery.summary().sent_packets(),
            peer_med_advertisements: report.peer_responses(),
        },
        SendMode::BurstOrObservation(u32::from(probe.send_count())),
        format,
        output,
    )
}

pub fn write_dcbx(
    context: &Context<'_>,
    probe: &l2_active::discovery::DcbxProbe,
    report: &l2_active::discovery::DcbxReport,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    use l2_active::discovery::DcbxAssessmentStatus;
    let (status, evidence) = match report.status() {
        DcbxAssessmentStatus::PeerMatched => ("peer_profile_matched", Evidence::Observed),
        DcbxAssessmentStatus::PeerMismatch => ("peer_profile_mismatch", Evidence::Findings),
        DcbxAssessmentStatus::LldpActivityObserved => {
            ("lldp_activity_observed", Evidence::Observed)
        }
        DcbxAssessmentStatus::Inconclusive => ("inconclusive", Evidence::Inconclusive),
    };
    let profile = probe.profile();
    let ets = profile.ets();
    let pfc = profile.pfc();
    let mut applications = Vec::new();
    applications
        .try_reserve_exact(profile.applications().len())
        .map_err(|_| Error::Allocation)?;
    for application in profile.applications() {
        applications.push(DcbxApplicationView {
            priority: application.priority(),
            selector: dcbx_selector_name(application.selector()),
            protocol: application.protocol(),
        });
    }
    let discovery = report.discovery();
    write_cdp_active(
        context,
        Operation {
            name: "dcbx_assess",
            status,
            evidence,
            limitation: l2_active::discovery::DcbxReport::limitation(),
        },
        discovery,
        DcbxDetails {
            unmatched_packets: discovery.unmatched_packets(),
            advertised_port_hex: frame_hex(profile.port_id())?,
            ttl_seconds: profile.ttl_seconds(),
            ets_willing: ets.willing(),
            credit_based_shaper: ets.credit_based_shaper(),
            max_traffic_classes: ets.max_traffic_classes(),
            priority_to_class: *ets.priority_to_class(),
            class_bandwidth: *ets.class_bandwidth(),
            algorithms: ets.algorithms().map(dcbx_tsa_name),
            pfc_willing: pfc.willing(),
            macsec_bypass_capable: pfc.macsec_bypass_capable(),
            pfc_traffic_classes: pfc.max_traffic_classes(),
            enabled_priorities: pfc.enabled_priorities(),
            applications,
            advertisements_sent: discovery.summary().sent_packets(),
            matched_peers: report.matched_peers(),
            mismatched_peers: report.mismatched_peers(),
        },
        SendMode::BurstOrObservation(u32::from(probe.send_count())),
        format,
        output,
    )
}

const fn dcbx_tsa_name(value: l2_active::discovery::DcbxTsa) -> &'static str {
    match value {
        l2_active::discovery::DcbxTsa::Strict => "strict",
        l2_active::discovery::DcbxTsa::CreditBasedShaper => "credit_based_shaper",
        l2_active::discovery::DcbxTsa::EnhancedTransmissionSelection => "ets",
        l2_active::discovery::DcbxTsa::VendorSpecific => "vendor_specific",
    }
}

const fn dcbx_selector_name(value: l2_active::discovery::DcbxApplicationSelector) -> &'static str {
    match value {
        l2_active::discovery::DcbxApplicationSelector::EtherType => "ethertype",
        l2_active::discovery::DcbxApplicationSelector::TcpOrSctp => "tcp_or_sctp",
        l2_active::discovery::DcbxApplicationSelector::UdpOrDccp => "udp_or_dccp",
        l2_active::discovery::DcbxApplicationSelector::AnyTransportPort => "any_transport",
    }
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
