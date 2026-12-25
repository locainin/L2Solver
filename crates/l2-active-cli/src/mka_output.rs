//! Render MKA posture claims without exposing raw key-server traffic or key material

use std::io::{self, Write};

use l2_active::mka::{MkaMacsecCapability, MkaPostureProbe, MkaReport};
use l2_active_linux::VlanInfo;
use serde::Serialize;

use crate::{
    ActiveOutcome, Dot1xProbeArgs, Error, MacText, OutputFormat,
    report_common::{self, Evidence, ProbeHeader, SendMode, map_entries},
};

const LIMITATION: &str = "MKA posture is structurally decoded but not cryptographically verified without the assessment CAK/ICK; EAPOL Start transmission does not prove MACsec enforcement";

#[derive(Serialize)]
struct Scope {
    source_mac: MacText,
    dedicated_interface_acknowledged: bool,
}

#[derive(Serialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the serialized posture preserves independent MKA capability and evidence flags"
)]
struct Posture {
    source_mac: MacText,
    version: u8,
    key_server_priority: u8,
    key_server: bool,
    macsec_desired: bool,
    capability: &'static str,
    sci: String,
    key_use_present: bool,
    distributed_sak_present: bool,
    cipher_suite: Option<[u8; 8]>,
    icv_present: bool,
    cryptographically_verified: bool,
    captured_bytes: usize,
    original_bytes: u32,
}

#[derive(Serialize)]
struct Body {
    authenticated: bool,
    postures: Vec<Posture>,
    malformed_candidates: u32,
    unmatched_packets: u32,
}

pub fn write(
    options: &Dot1xProbeArgs,
    vlan: Option<VlanInfo>,
    probe: &MkaPostureProbe,
    report: &MkaReport,
    close_error: Option<&io::Error>,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let observed = !report.observations().is_empty();
    let header = ProbeHeader {
        operation: "mka_posture",
        status: if observed { "observed" } else { "no_posture" },
        evidence: Evidence::observed(observed),
        interface: &options.scope.interface,
        vlan,
        limits: probe.limits(),
        summary: report.summary(),
        send_mode: SendMode::Single,
        close_error,
        limitation: LIMITATION,
    };
    report_common::write_standard_probe(
        "MKA posture",
        &header,
        format,
        output,
        |output| write_text(report, output),
        || build_json(options, probe, report),
    )
}

fn write_text(report: &MkaReport, output: &mut impl Write) -> Result<(), Error> {
    for observation in report.observations() {
        let posture = observation.posture();
        writeln!(
            output,
            "MKA: source {}  version {}  key-server={}  priority={}  capability={}  verified=false",
            MacText(observation.source_mac().bytes()),
            posture.version(),
            posture.key_server(),
            posture.key_server_priority(),
            capability_name(posture.capability()),
        )
        .map_err(Error::Output)?;
    }
    writeln!(
        output,
        "Malformed candidates: {}; unmatched packets: {}",
        report.malformed_candidates(),
        report.unmatched_packets()
    )
    .map_err(Error::Output)
}

fn build_json(
    options: &Dot1xProbeArgs,
    probe: &MkaPostureProbe,
    report: &MkaReport,
) -> Result<(Scope, Body), Error> {
    let postures = map_entries(report.observations(), |observation| {
        let posture = observation.posture();
        let [b0, b1, b2, b3, b4, b5, p0, p1] = posture.sci();
        Ok(Posture {
            source_mac: MacText(observation.source_mac().bytes()),
            version: posture.version(),
            key_server_priority: posture.key_server_priority(),
            key_server: posture.key_server(),
            macsec_desired: posture.macsec_desired(),
            capability: capability_name(posture.capability()),
            sci: format!(
                "{}:{:04x}",
                MacText([b0, b1, b2, b3, b4, b5]),
                u16::from_be_bytes([p0, p1])
            ),
            key_use_present: posture.key_use_present(),
            distributed_sak_present: posture.distributed_sak_present(),
            cipher_suite: posture.cipher_suite(),
            icv_present: posture.icv_present(),
            cryptographically_verified: posture.cryptographically_verified(),
            captured_bytes: observation.frame().captured_len(),
            original_bytes: observation.frame().metadata().original_len(),
        })
    })?;
    Ok((
        Scope {
            source_mac: MacText(probe.source_mac().bytes()),
            dedicated_interface_acknowledged: options.dedicated_interface,
        },
        Body {
            authenticated: false,
            postures,
            malformed_candidates: report.malformed_candidates(),
            unmatched_packets: report.unmatched_packets(),
        },
    ))
}

const fn capability_name(capability: MkaMacsecCapability) -> &'static str {
    match capability {
        MkaMacsecCapability::NotImplemented => "not_implemented",
        MkaMacsecCapability::Integrity => "integrity",
        MkaMacsecCapability::Confidentiality => "confidentiality",
        MkaMacsecCapability::ConfidentialityWithOffsets => "confidentiality_with_offsets",
    }
}
