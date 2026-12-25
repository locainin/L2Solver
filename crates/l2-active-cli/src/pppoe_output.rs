//! Render correlated `PPPoE` Access Concentrator discovery without exposing session tokens

use std::io::{self, Write};

use l2_active::pppoe::{PppoeDiscoveryProbe, PppoeDiscoveryReport, PppoeDiscoveryStatus};
use l2_active_linux::VlanInfo;
use serde::Serialize;

use crate::{
    ActiveOutcome, Error, MacText, OutputFormat, PppoeDiscoverArgs,
    report_common::{self, Evidence, ProbeHeader, SendMode, expected_match_label, map_entries},
};

const LIMITATION: &str = "PADO replies are unauthenticated claims; silence does not prove that no Access Concentrator is reachable, and this command does not establish a PPP session";

#[derive(Serialize)]
struct Scope {
    source_mac: MacText,
    service_name: String,
    expected_access_concentrators: Option<Vec<MacText>>,
}

#[derive(Serialize)]
struct Offer {
    source_mac: MacText,
    access_concentrator_name: String,
    service_name: String,
    matches_expected: Option<bool>,
    ac_cookie_present: bool,
    ac_cookie_bytes: usize,
    relay_session_id_present: bool,
    relay_session_id_bytes: usize,
    captured_bytes: usize,
    original_bytes: u32,
}

#[derive(Serialize)]
struct Body {
    unmatched_packets: u32,
    authenticated: bool,
    offers: Vec<Offer>,
}

pub fn write(
    options: &PppoeDiscoverArgs,
    vlan: Option<VlanInfo>,
    probe: &PppoeDiscoveryProbe,
    report: &PppoeDiscoveryReport,
    close_error: Option<&io::Error>,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let status = status_name(report.status());
    let evidence = match report.status() {
        PppoeDiscoveryStatus::NoOffer => Evidence::Inconclusive,
        PppoeDiscoveryStatus::Observed | PppoeDiscoveryStatus::MatchedExpected => {
            Evidence::Observed
        }
        PppoeDiscoveryStatus::UnexpectedAccessConcentrator => Evidence::Findings,
    };
    let header = ProbeHeader {
        operation: "pppoe_discover",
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
        "PPPoE discovery",
        &header,
        format,
        output,
        |output| write_offers_text(probe, report, output),
        || build_json_body(probe, report),
    )
}

fn write_offers_text(
    probe: &PppoeDiscoveryProbe,
    report: &PppoeDiscoveryReport,
    output: &mut impl Write,
) -> Result<(), Error> {
    for observation in report.observations() {
        let offer = observation.advertisement();
        let expected = probe
            .expected_access_concentrators()
            .map(|items| items.contains(&offer.source_mac()));
        writeln!(
            output,
            "PADO: source {}  AC={}  service={}  cookie={} bytes  relay-id={} bytes  expected: {}",
            MacText(offer.source_mac().bytes()),
            String::from_utf8_lossy(offer.ac_name()).escape_debug(),
            String::from_utf8_lossy(offer.service_name()).escape_debug(),
            offer.ac_cookie().map_or(0, <[u8]>::len),
            offer.relay_session_id().map_or(0, <[u8]>::len),
            expected_match_label(expected),
        )
        .map_err(Error::Output)?;
    }
    writeln!(output, "Unmatched packets: {}", report.unmatched_packets()).map_err(Error::Output)
}

fn build_json_body(
    probe: &PppoeDiscoveryProbe,
    report: &PppoeDiscoveryReport,
) -> Result<(Scope, Body), Error> {
    let offers = map_entries(report.observations(), |observation| {
        let offer = observation.advertisement();
        let cookie_bytes = offer.ac_cookie().map_or(0, <[u8]>::len);
        let relay_bytes = offer.relay_session_id().map_or(0, <[u8]>::len);
        Ok(Offer {
            source_mac: MacText(offer.source_mac().bytes()),
            access_concentrator_name: String::from_utf8_lossy(offer.ac_name()).into_owned(),
            service_name: String::from_utf8_lossy(offer.service_name()).into_owned(),
            matches_expected: probe
                .expected_access_concentrators()
                .map(|items| items.contains(&offer.source_mac())),
            ac_cookie_present: offer.ac_cookie().is_some(),
            ac_cookie_bytes: cookie_bytes,
            relay_session_id_present: offer.relay_session_id().is_some(),
            relay_session_id_bytes: relay_bytes,
            captured_bytes: observation.frame().captured_len(),
            original_bytes: observation.frame().metadata().original_len(),
        })
    })?;
    let expected_access_concentrators = probe
        .expected_access_concentrators()
        .map(|items| items.iter().map(|mac| MacText(mac.bytes())).collect());
    Ok((
        Scope {
            source_mac: MacText(probe.source_mac().bytes()),
            service_name: String::from_utf8_lossy(probe.service_name()).into_owned(),
            expected_access_concentrators,
        },
        Body {
            unmatched_packets: report.unmatched_packets(),
            authenticated: false,
            offers,
        },
    ))
}

const fn status_name(status: PppoeDiscoveryStatus) -> &'static str {
    match status {
        PppoeDiscoveryStatus::NoOffer => "no_offer",
        PppoeDiscoveryStatus::Observed => "observed",
        PppoeDiscoveryStatus::MatchedExpected => "matched_expected",
        PppoeDiscoveryStatus::UnexpectedAccessConcentrator => "unexpected_access_concentrator",
    }
}
