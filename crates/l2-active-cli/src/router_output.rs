//! Render observed IPv6 Router Advertisements and allowlist comparisons

use std::{
    io::{self, Write},
    net::Ipv6Addr,
};

use l2_active::router::{RouterProbe, RouterReport, RouterStatus};
use l2_active_linux::VlanInfo;
use serde::Serialize;

use super::{
    ActiveOutcome, Error, OutputFormat, RouterProbeArgs, format_mac,
    report_common::{
        self, CapturedFrameView, Evidence, ProbeHeader, SendMode, expected_match_label, map_entries,
    },
};

const LIMITATION: &str = "Router advertisements are unauthenticated claims unless SEND is enforced; silence does not prove RA Guard is active";

#[derive(Serialize)]
struct Scope {
    source_ip: Ipv6Addr,
    source_mac: String,
    expected_routers: Option<Vec<String>>,
}

#[derive(Serialize)]
struct PrefixView {
    prefix: Ipv6Addr,
    prefix_len: u8,
    on_link: bool,
    autonomous: bool,
    valid_lifetime_secs: u32,
    preferred_lifetime_secs: u32,
}

#[derive(Serialize)]
struct RouterView {
    ethernet_mac: String,
    source_ip: Ipv6Addr,
    cur_hop_limit: u8,
    managed: bool,
    other: bool,
    preference: &'static str,
    router_lifetime_secs: u16,
    source_lladdr: Option<String>,
    lladdr_mismatch: bool,
    prefixes: Vec<PrefixView>,
    rdnss: Vec<Ipv6Addr>,
    matches_expected: Option<bool>,
    #[serde(flatten)]
    frame: CapturedFrameView,
}

#[derive(Serialize)]
struct Body {
    unmatched_packets: u32,
    authenticated: bool,
    routers: Vec<RouterView>,
}

pub fn write(
    options: &RouterProbeArgs,
    vlan: Option<VlanInfo>,
    probe: &RouterProbe,
    report: &RouterReport,
    close_error: Option<&io::Error>,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let status = status_name(report.status());
    let evidence = if report.has_findings() {
        Evidence::Findings
    } else if report.status() == RouterStatus::NoReply {
        Evidence::Inconclusive
    } else {
        Evidence::Observed
    };
    let header = ProbeHeader {
        operation: "ndp_router_probe",
        status,
        evidence,
        interface: &options.interface,
        vlan,
        limits: probe.limits(),
        summary: report.summary(),
        send_mode: SendMode::Single,
        close_error,
        limitation: LIMITATION,
    };
    report_common::write_probe(
        &header,
        format,
        output,
        |scope, outcome, output| {
            report_common::write_probe_header(
                "IPv6 router probe",
                scope,
                status,
                outcome,
                report.summary(),
                output,
            )?;
            write_routers_text(probe, report, output)?;
            report_common::write_text_quality(report.summary(), close_error, output)
        },
        || build_json_body(probe, report),
    )
}

fn write_routers_text(
    probe: &RouterProbe,
    report: &RouterReport,
    output: &mut impl Write,
) -> Result<(), Error> {
    for obs in report.observations() {
        let ra = obs.advertisement();
        let expected = probe
            .expected_routers()
            .map(|list| list.contains(&ra.ethernet_mac));
        writeln!(
            output,
            "Router: {} ({})  lifetime {}s  M={} O={} pref={}  prefixes={}  rdnss={}  lladdr_mismatch={}  expected: {}",
            format_mac(ra.ethernet_mac.bytes()),
            ra.source_ip,
            ra.router_lifetime_secs,
            ra.managed,
            ra.other,
            ra.preference.as_str(),
            ra.prefixes.len(),
            ra.rdnss.len(),
            ra.has_lladdr_mismatch(),
            expected_match_label(expected),
        )
        .map_err(Error::Output)?;
    }
    writeln!(output, "Unmatched packets: {}", report.unmatched_packets()).map_err(Error::Output)
}

fn build_json_body(probe: &RouterProbe, report: &RouterReport) -> Result<(Scope, Body), Error> {
    let routers = map_entries(report.observations(), |obs| {
        let ra = obs.advertisement();
        let prefixes = map_entries(&ra.prefixes, |p| {
            Ok(PrefixView {
                prefix: p.prefix,
                prefix_len: p.prefix_len,
                on_link: p.on_link,
                autonomous: p.autonomous,
                valid_lifetime_secs: p.valid_lifetime_secs,
                preferred_lifetime_secs: p.preferred_lifetime_secs,
            })
        })?;
        Ok(RouterView {
            ethernet_mac: format_mac(ra.ethernet_mac.bytes()),
            source_ip: ra.source_ip,
            cur_hop_limit: ra.cur_hop_limit,
            managed: ra.managed,
            other: ra.other,
            preference: ra.preference.as_str(),
            router_lifetime_secs: ra.router_lifetime_secs,
            source_lladdr: ra.source_lladdr.map(|mac| format_mac(mac.bytes())),
            lladdr_mismatch: ra.has_lladdr_mismatch(),
            prefixes,
            rdnss: ra.rdnss.clone(),
            matches_expected: probe
                .expected_routers()
                .map(|list| list.contains(&ra.ethernet_mac)),
            frame: CapturedFrameView::new(obs.frame())?,
        })
    })?;
    let expected_routers = probe.expected_routers().map(|list| {
        list.iter()
            .map(|mac| format_mac(mac.bytes()))
            .collect::<Vec<_>>()
    });
    Ok((
        Scope {
            source_ip: probe.source_ip(),
            source_mac: format_mac(probe.source_mac().bytes()),
            expected_routers,
        },
        Body {
            unmatched_packets: report.unmatched_packets(),
            authenticated: false,
            routers,
        },
    ))
}

const fn status_name(status: RouterStatus) -> &'static str {
    match status {
        RouterStatus::NoReply => "no_reply",
        RouterStatus::Observed => "observed",
        RouterStatus::MatchedExpected => "matched_expected",
        RouterStatus::UnexpectedRouter => "unexpected_router",
    }
}
