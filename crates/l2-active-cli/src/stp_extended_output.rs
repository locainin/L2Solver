//! Render bounded MSTP and PVST+ evidence without exposing raw control-plane frames

use std::io::{self, Write};

use l2_active::stp::{MstpProbe, MstpReport, PvstProbe, PvstReport};
use l2_active_linux::VlanInfo;
use serde::Serialize;

use crate::{
    ActiveOutcome, Error, MacText, MstpArgs, OutputFormat, PvstArgs,
    report_common::{self, Evidence, ProbeHeader, SendMode, map_entries},
};

#[derive(Serialize)]
struct MstpScope {
    source_mac: MacText,
    external_root: MacText,
    regional_root: MacText,
    region_name: String,
    revision: u16,
    digest: String,
    external_root_cost: u32,
    internal_root_cost: u32,
    port_number: u16,
    remaining_hops: u8,
}

#[derive(Serialize)]
struct PvstScope<'a> {
    source_mac: MacText,
    root_mac: MacText,
    vlans: &'a [u16],
}

#[derive(Serialize)]
struct PeerFrame {
    captured_bytes: usize,
    original_bytes: u32,
}

#[derive(Serialize)]
struct PvstPeerFrame {
    vlan: u16,
    captured_bytes: usize,
    original_bytes: u32,
}

#[derive(Serialize)]
struct Body<T> {
    peer_advertisements: Vec<T>,
    unmatched_packets: u32,
}

pub fn write_mstp(
    options: &MstpArgs,
    vlan: Option<VlanInfo>,
    probe: &MstpProbe,
    report: &MstpReport,
    close_error: Option<&io::Error>,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let observed = !report.observations().is_empty();
    let header = ProbeHeader {
        operation: "mstp_assess",
        status: if observed {
            "same_region_peer_observed"
        } else {
            "inconclusive"
        },
        evidence: Evidence::observed(observed),
        interface: &options.scope.interface,
        vlan,
        limits: probe.limits(),
        summary: report.summary(),
        send_mode: SendMode::Burst(u32::from(probe.sends().get())),
        close_error,
        limitation: "A same-region peer BPDU is packet-backed evidence of MSTP visibility, not proof of a role change, digest acceptance, or protection enforcement",
    };
    report_common::write_standard_probe(
        "MSTP assessment",
        &header,
        format,
        output,
        |output| {
            writeln!(
                output,
                "Same-region peer BPDUs: {}; unmatched packets: {}",
                report.observations().len(),
                report.unmatched_packets()
            )
            .map_err(Error::Output)
        },
        || {
            let peers = map_entries(report.observations(), |item| {
                Ok(PeerFrame {
                    captured_bytes: item.frame().captured_len(),
                    original_bytes: item.frame().metadata().original_len(),
                })
            })?;
            Ok((
                MstpScope {
                    source_mac: MacText(probe.source_mac().bytes()),
                    external_root: MacText(probe.external_root().bytes()),
                    regional_root: MacText(probe.regional_root().bytes()),
                    region_name: String::from_utf8_lossy(probe.region_name()).into_owned(),
                    revision: probe.revision(),
                    digest: report_common::frame_hex(&probe.digest())?,
                    external_root_cost: probe.external_root_cost(),
                    internal_root_cost: probe.internal_root_cost(),
                    port_number: probe.port_number().get(),
                    remaining_hops: probe.remaining_hops().get(),
                },
                Body {
                    peer_advertisements: peers,
                    unmatched_packets: report.unmatched_packets(),
                },
            ))
        },
    )
}

pub fn write_pvst(
    options: &PvstArgs,
    vlan: Option<VlanInfo>,
    probe: &PvstProbe,
    report: &PvstReport,
    close_error: Option<&io::Error>,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let observed = !report.observations().is_empty();
    let header = ProbeHeader {
        operation: "pvst_assess",
        status: if observed {
            "selected_vlan_peer_observed"
        } else {
            "inconclusive"
        },
        evidence: Evidence::observed(observed),
        interface: &options.scope.interface,
        vlan,
        limits: probe.limits(),
        summary: report.summary(),
        send_mode: SendMode::Burst(
            u32::try_from(probe.vlans().len()).map_err(|_| Error::Allocation)?,
        ),
        close_error,
        limitation: "A selected-VLAN peer BPDU proves PVST+ visibility only; it does not prove root election, VLAN reachability, or protection enforcement",
    };
    report_common::write_standard_probe(
        "PVST+ assessment",
        &header,
        format,
        output,
        |output| {
            writeln!(
                output,
                "Selected-VLAN peer BPDUs: {}; unmatched packets: {}",
                report.observations().len(),
                report.unmatched_packets()
            )
            .map_err(Error::Output)
        },
        || {
            let peers = map_entries(report.observations(), |item| {
                Ok(PvstPeerFrame {
                    vlan: item.vlan(),
                    captured_bytes: item.frame().captured_len(),
                    original_bytes: item.frame().metadata().original_len(),
                })
            })?;
            Ok((
                PvstScope {
                    source_mac: MacText(probe.source_mac().bytes()),
                    root_mac: MacText(probe.root_mac().bytes()),
                    vlans: probe.vlans(),
                },
                Body {
                    peer_advertisements: peers,
                    unmatched_packets: report.unmatched_packets(),
                },
            ))
        },
    )
}
