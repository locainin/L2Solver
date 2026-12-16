//! Preserve baseline STP and RSTP claims without inferring enforcement

use std::io::{self, Write};

use l2_active::{
    Limits,
    stp::{StpEvidence, StpReport},
};
use l2_active_linux::{InterfaceSelector, VlanInfo};
use serde::Serialize;

use super::collection::{Collection, Context, Diagnostics, FrameView, Operation};
use crate::{
    ActiveOutcome, Error, MacText, OutputFormat,
    report_common::{Evidence, SendMode},
};

#[derive(Serialize)]
struct Bridge {
    priority_and_extension: u16,
    mac: MacText,
}

#[derive(Serialize)]
struct Timers {
    message_age_ticks: u16,
    max_age_ticks: u16,
    hello_ticks: u16,
    forward_delay_ticks: u16,
    ticks_per_second: u16,
}

#[derive(Serialize)]
struct Decoded {
    version: u8,
    bpdu_type: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    flags_raw: Option<u8>,
    root: Option<Bridge>,
    bridge: Option<Bridge>,
    port_id: Option<u16>,
    root_path_cost: Option<u32>,
    timers: Option<Timers>,
}

#[derive(Serialize)]
struct Observation {
    disposition: &'static str,
    detail: Option<String>,
    decoded: Option<Decoded>,
    #[serde(flatten)]
    frame: FrameView,
}

#[derive(Serialize)]
struct Details {
    unrelated_packets: u32,
    sender_root_claim_changes: bool,
}

#[derive(Serialize)]
struct ProbeDetails {
    unrelated_packets: u32,
    superior_root_advertised: bool,
    claimed_priority_and_extension: u16,
    claimed_root_and_bridge_mac: MacText,
    advertisements_sent: u32,
}

#[derive(Serialize)]
struct TcnProbeDetails {
    unrelated_packets: u32,
    notifications_sent: u32,
    topology_change_acknowledgements: usize,
}

#[derive(Serialize)]
struct ExtendedProbeDetails {
    unrelated_packets: u32,
    advertisements_sent: u32,
}

pub fn write_extended_probe(
    operation: &'static str,
    limitation: &'static str,
    context: &Context<'_>,
    report: &StpReport,
    expected_sends: u32,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let obs = observations(report, None)?;
    let interface_down = report.summary().stop_reason() == l2_active::StopReason::InterfaceDown;
    let fully_decoded = obs.decoded_count != 0 && obs.decoded_count == obs.items.len();
    let (status, evidence) = if interface_down {
        ("interface_down_after_advertisement", Evidence::Observed)
    } else if fully_decoded {
        ("stp_activity_observed", Evidence::Observed)
    } else {
        ("inconclusive", Evidence::Inconclusive)
    };
    Collection {
        operation: Operation {
            name: operation,
            status,
            evidence,
            limitation,
        },
        interface: context.interface,
        vlan: context.vlan,
        limits: context.limits,
        summary: report.summary(),
        observations: obs.items,
        details: ExtendedProbeDetails {
            unrelated_packets: report.unrelated_packets(),
            advertisements_sent: report.summary().sent_packets(),
        },
        close_error: context.close_error,
        diagnostics: Diagnostics::CodesOnly,
        send_mode: SendMode::BurstOrInterfaceDown(expected_sends),
    }
    .write(format, output)
}

struct StpObservations {
    items: Vec<Observation>,
    decoded_count: usize,
    root_claims: usize,
    superior_root_advertised: bool,
    topology_change_acknowledgements: usize,
}

pub fn write_tcn_probe(
    interface: &InterfaceSelector,
    vlan: Option<VlanInfo>,
    limits: Limits,
    report: &StpReport,
    close_error: Option<&io::Error>,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let obs = observations(report, None)?;
    let acknowledgements = obs.topology_change_acknowledgements;
    let complete_decode = obs.decoded_count != 0 && obs.decoded_count == obs.items.len();
    let (status, evidence) = if acknowledgements != 0 {
        ("topology_change_acknowledged", Evidence::Observed)
    } else if complete_decode {
        ("stp_activity_observed", Evidence::Observed)
    } else {
        ("inconclusive", Evidence::Inconclusive)
    };
    Collection {
        operation: Operation {
            name: "stp_tcn_assess",
            status,
            evidence,
            limitation: "A Configuration BPDU with the topology-change acknowledgement bit is a protocol response observed during the bounded TCN window; without a baseline or switch control-plane telemetry it does not prove causality, CAM-table flushing, or end-to-end topology propagation",
        },
        interface,
        vlan,
        limits,
        summary: report.summary(),
        observations: obs.items,
        details: TcnProbeDetails {
            unrelated_packets: report.unrelated_packets(),
            notifications_sent: report.summary().sent_packets(),
            topology_change_acknowledgements: acknowledgements,
        },
        close_error,
        diagnostics: Diagnostics::CodesOnly,
        send_mode: SendMode::Burst(u32::from(l2_active::stp::STP_TCN_SENDS)),
    }
    .write(format, output)
}

pub fn write_probe(
    context: &Context<'_>,
    source_mac: [u8; 6],
    report: &StpReport,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let obs = observations(report, Some(source_mac))?;
    let (status, evidence) = if obs.superior_root_advertised {
        ("superior_root_advertised", Evidence::Findings)
    } else if report.summary().stop_reason() == l2_active::StopReason::InterfaceDown {
        ("guard_triggered", Evidence::Observed)
    } else if obs.root_claims != 0 && obs.decoded_count == obs.items.len() {
        ("peer_root_observed", Evidence::Observed)
    } else {
        ("inconclusive", Evidence::Inconclusive)
    };
    Collection {
        operation: Operation {
            name: "stp_guard_assess",
            status,
            evidence,
            limitation: "A priority-zero BPDU can alter spanning-tree state; an inbound claim carrying the probe root indicates propagation and interface-down indicates a guard response, but an unrelated peer root does not prove resistance and silence cannot distinguish filtering, Root Guard, BPDU Guard, or lack of STP visibility",
        },
        interface: context.interface,
        vlan: context.vlan,
        limits: context.limits,
        summary: report.summary(),
        observations: obs.items,
        details: ProbeDetails {
            unrelated_packets: report.unrelated_packets(),
            superior_root_advertised: obs.superior_root_advertised,
            claimed_priority_and_extension: 0,
            claimed_root_and_bridge_mac: MacText(source_mac),
            advertisements_sent: report.summary().sent_packets(),
        },
        close_error: context.close_error,
        diagnostics: Diagnostics::CodesOnly,
        send_mode: SendMode::BurstOrInterfaceDown(u32::from(l2_active::stp::STP_GUARD_SENDS)),
    }
    .write(format, output)
}

pub fn write(
    interface: &InterfaceSelector,
    vlan: Option<VlanInfo>,
    limits: Limits,
    report: &StpReport,
    close_error: Option<&io::Error>,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let obs = observations(report, None)?;
    let observed = obs.decoded_count != 0;
    let interpreted = obs.decoded_count == report.observations().len();
    Collection {
        operation: Operation {
            name: "stp_observe",
            status: if observed { "observed" } else { "inconclusive" },
            evidence: if observed && interpreted { Evidence::Observed } else { Evidence::Inconclusive },
            limitation: "BPDUs and root claims are unauthenticated; changed claims do not establish a topology change, and silence does not prove BPDU guard or filtering",
        },
        interface,
        vlan,
        limits,
        summary: report.summary(),
        observations: obs.items,
        details: Details {
            unrelated_packets: report.unrelated_packets(),
            sender_root_claim_changes: report.has_sender_root_changes(),
        },
        close_error,
        diagnostics: Diagnostics::Detailed,
        send_mode: SendMode::Listen,
    }
    .write(format, output)
}

fn observations(
    report: &StpReport,
    superior_root: Option<[u8; 6]>,
) -> Result<StpObservations, Error> {
    let mut items = Vec::new();
    items
        .try_reserve_exact(report.observations().len())
        .map_err(|_| Error::Allocation)?;
    let mut decoded_count = 0;
    let mut root_claims = 0;
    let mut superior_root_advertised = false;
    let mut topology_change_acknowledgements = 0;
    for item in report.observations() {
        let (disposition, detail) = match item.evidence() {
            StpEvidence::Decoded => {
                decoded_count += 1;
                ("decoded", None)
            }
            StpEvidence::Malformed(error) => ("malformed", Some(format!("{error:?}"))),
            StpEvidence::Unsupported(error) => ("unsupported", Some(error.to_string())),
        };
        let decoded = item.decoded().map(|decoded| {
            let has_root = decoded.root.is_some();
            root_claims += usize::from(has_root);
            topology_change_acknowledgements +=
                usize::from(has_root && decoded.flags.topology_change_ack());
            superior_root_advertised |= decoded.root.is_some_and(|root| {
                superior_root == Some(root.mac) && root.wire_priority_and_extension() == 0
            });
            Decoded {
                version: decoded.version_id,
                bpdu_type: decoded.type_id,
                // TCN decoding uses an internal zero placeholder because no flags byte exists
                flags_raw: decoded.root.map(|_| decoded.flags.raw),
                root: decoded.root.map(|root| Bridge {
                    priority_and_extension: root.wire_priority_and_extension(),
                    mac: MacText(root.mac),
                }),
                bridge: decoded.bridge.map(|bridge| Bridge {
                    priority_and_extension: bridge.wire_priority_and_extension(),
                    mac: MacText(bridge.mac),
                }),
                port_id: decoded.port.map(|port| port.raw),
                root_path_cost: decoded.cost,
                timers: decoded.timers.map(|timers| Timers {
                    message_age_ticks: timers.message_age,
                    max_age_ticks: timers.max_age,
                    hello_ticks: timers.hello_time,
                    forward_delay_ticks: timers.forward_delay,
                    ticks_per_second: 256,
                }),
            }
        });
        items.push(Observation {
            disposition,
            detail,
            decoded,
            frame: FrameView::new(item.frame())?,
        });
    }
    Ok(StpObservations {
        items,
        decoded_count,
        root_claims,
        superior_root_advertised,
        topology_change_acknowledgements,
    })
}
