//! Render observed `DHCPv6` Advertise responses and server allowlist comparisons

use std::{
    io::{self, Write},
    net::Ipv6Addr,
};

use l2_active::dhcpv6::{Dhcpv6Probe, Dhcpv6Report, Dhcpv6Status};
use l2_active_linux::VlanInfo;
use serde::Serialize;

use super::{
    ActiveOutcome, Dhcpv6ProbeArgs, Error, MacText, OutputFormat,
    report_common::{
        self, CapturedFrameView, Evidence, ProbeHeader, SendMode, expected_match_label, frame_hex,
        map_entries,
    },
};

const LIMITATION: &str = "DHCPv6 Advertise messages are unauthenticated claims; silence does not prove DHCPv6 Guard is active";

#[derive(Serialize)]
struct Scope {
    source_ip: Ipv6Addr,
    source_mac: MacText,
    transaction_id: String,
    expected_servers: Option<Vec<MacText>>,
}

#[derive(Serialize)]
struct ServerOffer<'a> {
    server_mac: MacText,
    server_ip: Ipv6Addr,
    server_duid: String,
    preference: Option<u8>,
    status_code: Option<u16>,
    dns_servers: &'a [Ipv6Addr],
    matches_expected: Option<bool>,
    #[serde(flatten)]
    frame: CapturedFrameView,
}

#[derive(Serialize)]
struct Body<'a> {
    unmatched_packets: u32,
    authenticated: bool,
    offers: Vec<ServerOffer<'a>>,
}

pub fn write(
    options: &Dhcpv6ProbeArgs,
    vlan: Option<VlanInfo>,
    probe: &Dhcpv6Probe,
    report: &Dhcpv6Report,
    close_error: Option<&io::Error>,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let status = status_name(report.status());
    let evidence = match report.status() {
        Dhcpv6Status::NoOffer => Evidence::Inconclusive,
        Dhcpv6Status::Observed | Dhcpv6Status::MatchedExpected => Evidence::Observed,
        Dhcpv6Status::UnexpectedServer => Evidence::Findings,
    };
    let header = ProbeHeader {
        operation: "dhcpv6_probe",
        status,
        evidence,
        interface: &options.scope.interface,
        vlan,
        limits: probe.limits(),
        summary: report.summary(),
        send_mode: SendMode::Single,
        close_error,
        limitation: LIMITATION,
    };
    report_common::write_standard_probe(
        "DHCPv6 probe",
        &header,
        format,
        output,
        |output| write_offers_text(probe, report, output),
        || build_json_body(probe, report),
    )
}

fn write_offers_text(
    probe: &Dhcpv6Probe,
    report: &Dhcpv6Report,
    output: &mut impl Write,
) -> Result<(), Error> {
    for obs in report.observations() {
        let adv = obs.advertise();
        let expected = probe
            .expected_servers()
            .map(|list| list.contains(&adv.server_mac));
        writeln!(
            output,
            "Advertise: server {} ({})  duid={}  pref={:?}  dns={}  expected: {}",
            MacText(adv.server_mac.bytes()),
            adv.server_ip,
            frame_hex(&adv.server_duid)?,
            adv.preference,
            adv.dns_servers.len(),
            expected_match_label(expected),
        )
        .map_err(Error::Output)?;
    }
    writeln!(output, "Unmatched packets: {}", report.unmatched_packets()).map_err(Error::Output)
}

fn build_json_body<'a>(
    probe: &Dhcpv6Probe,
    report: &'a Dhcpv6Report,
) -> Result<(Scope, Body<'a>), Error> {
    let offers = map_entries(report.observations(), |obs| {
        let adv = obs.advertise();
        Ok(ServerOffer {
            server_mac: MacText(adv.server_mac.bytes()),
            server_ip: adv.server_ip,
            server_duid: frame_hex(&adv.server_duid)?,
            preference: adv.preference,
            status_code: adv.status_code,
            dns_servers: adv.dns_servers.as_slice(),
            matches_expected: probe
                .expected_servers()
                .map(|list| list.contains(&adv.server_mac)),
            frame: CapturedFrameView::new(obs.frame())?,
        })
    })?;
    let expected_servers = probe
        .expected_servers()
        .map(|list| map_entries(list, |mac| Ok(MacText(mac.bytes()))))
        .transpose()?;
    Ok((
        Scope {
            source_ip: probe.source_ip(),
            source_mac: MacText(probe.source_mac().bytes()),
            transaction_id: frame_hex(&probe.transaction())?,
            expected_servers,
        },
        Body {
            unmatched_packets: report.unmatched_packets(),
            authenticated: false,
            offers,
        },
    ))
}

const fn status_name(status: Dhcpv6Status) -> &'static str {
    match status {
        Dhcpv6Status::NoOffer => "no_offer",
        Dhcpv6Status::Observed => "observed",
        Dhcpv6Status::MatchedExpected => "matched_expected",
        Dhcpv6Status::UnexpectedServer => "unexpected_server",
    }
}
