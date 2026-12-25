//! Render authenticated VXLAN data-plane evidence without disclosing canary material

use std::{
    io::{self, Write},
    net::Ipv4Addr,
};

use l2_active::vxlan::{VxlanOutcome, VxlanProbe, VxlanReport};
use l2_active_linux::VlanInfo;
use serde::Serialize;

use crate::{
    ActiveOutcome, Error, MacText, OutputFormat, VxlanAssessArgs,
    report_common::{self, Evidence, ProbeHeader, SendMode, map_entries},
};

const LIMITATION: &str = "authenticated reverse VXLAN frames prove that the scoped canaries traversed the observed data path; they do not prove BGP EVPN route, remote MAC-table, or policy changes";

#[derive(Serialize)]
struct Scope {
    source_vteps: Vec<Endpoint>,
    destination_vtep: Endpoint,
    vni: u32,
    inner_source_mac: MacText,
    inner_destination_mac: MacText,
    interval_ms: u128,
    expected_steps: usize,
}

#[derive(Serialize)]
struct Endpoint {
    mac: MacText,
    ip: Ipv4Addr,
}

#[derive(Serialize)]
struct Observation {
    remote_vtep: Endpoint,
    returned_to_vtep: Endpoint,
    originating_vtep: Endpoint,
    inner_source_mac: MacText,
    inner_destination_mac: MacText,
    vni: u32,
    sequence: u64,
    authenticated: bool,
    captured_bytes: usize,
    original_bytes: u32,
}

#[derive(Serialize)]
struct Body {
    authenticated: bool,
    observed_steps: usize,
    invalid_canary_frames: u32,
    unmatched_packets: u32,
    proves_control_plane_change: bool,
    observations: Vec<Observation>,
}

pub fn write(
    options: &VxlanAssessArgs,
    vlan: Option<VlanInfo>,
    probe: &VxlanProbe,
    report: &VxlanReport,
    close_error: Option<&io::Error>,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let status = status_name(report.outcome());
    let evidence = Evidence::observed(!matches!(report.outcome(), VxlanOutcome::Inconclusive));
    let expected_steps = probe.authenticated_steps().len();
    let send_count = u32::try_from(expected_steps).map_err(|_| Error::Allocation)?;
    let header = ProbeHeader {
        operation: "vxlan_assess",
        status,
        evidence,
        interface: &options.scope.interface,
        vlan,
        limits: probe.limits(),
        summary: report.summary(),
        send_mode: SendMode::BurstOrObservation(send_count),
        close_error,
        limitation: LIMITATION,
    };
    report_common::write_standard_probe(
        "VXLAN assessment",
        &header,
        format,
        output,
        |output| {
            writeln!(
                output,
                "VNI {}  steps: {}/{}  invalid authenticated candidates: {}  unmatched: {}",
                probe.vni(),
                report.observations().len(),
                expected_steps,
                report.invalid_canary_frames(),
                report.unmatched_packets(),
            )
            .map_err(Error::Output)?;
            for observation in report.observations() {
                writeln!(
                    output,
                    "Authenticated return: sequence={} remote={}/{} originating={}/{} inner={}->{} captured={} original={}",
                    observation.sequence(),
                    MacText(observation.outer_source().mac().bytes()),
                    observation.outer_source().ip(),
                    MacText(observation.originating_vtep().mac().bytes()),
                    observation.originating_vtep().ip(),
                    MacText(observation.inner_source().bytes()),
                    MacText(observation.inner_destination().bytes()),
                    observation.frame().captured_len(),
                    observation.frame().metadata().original_len(),
                )
                .map_err(Error::Output)?;
            }
            Ok(())
        },
        || build_json(probe, report),
    )
}

fn build_json(probe: &VxlanProbe, report: &VxlanReport) -> Result<(Scope, Body), Error> {
    let source_vteps = probe
        .authenticated_steps()
        .map(|step| endpoint(step.source()))
        .collect();
    let observations = map_entries(report.observations(), |observation| {
        Ok(Observation {
            remote_vtep: endpoint(observation.outer_source()),
            returned_to_vtep: endpoint(observation.outer_destination()),
            originating_vtep: endpoint(observation.originating_vtep()),
            inner_source_mac: MacText(observation.inner_source().bytes()),
            inner_destination_mac: MacText(observation.inner_destination().bytes()),
            vni: observation.vni(),
            sequence: observation.sequence(),
            authenticated: true,
            captured_bytes: observation.frame().captured_len(),
            original_bytes: observation.frame().metadata().original_len(),
        })
    })?;
    let expected_steps = probe.authenticated_steps().len();
    Ok((
        Scope {
            source_vteps,
            destination_vtep: endpoint(probe.destination()),
            vni: probe.vni(),
            inner_source_mac: MacText(probe.inner_source().bytes()),
            inner_destination_mac: MacText(probe.inner_destination().bytes()),
            interval_ms: probe.interval().as_millis(),
            expected_steps,
        },
        Body {
            authenticated: !report.observations().is_empty(),
            observed_steps: report.observations().len(),
            invalid_canary_frames: report.invalid_canary_frames(),
            unmatched_packets: report.unmatched_packets(),
            proves_control_plane_change: report.proves_control_plane_change(),
            observations,
        },
    ))
}

const fn endpoint(value: l2_active::vxlan::VxlanEndpoint) -> Endpoint {
    Endpoint {
        mac: MacText(value.mac().bytes()),
        ip: value.ip(),
    }
}

const fn status_name(outcome: VxlanOutcome) -> &'static str {
    match outcome {
        VxlanOutcome::Inconclusive => "inconclusive",
        VxlanOutcome::AuthenticatedInjectionReturn => "authenticated_injection_return",
        VxlanOutcome::AuthenticatedMobilitySequence => "authenticated_mobility_sequence",
    }
}
