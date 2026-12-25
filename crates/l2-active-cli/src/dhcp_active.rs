//! Execute finite DHCP load and one-client server assessments

#[cfg(target_os = "linux")]
use std::{io, io::Write};

#[cfg(target_os = "linux")]
use l2_active::{
    RunSummary, StopReason,
    dhcp::{
        DhcpDiscoverLoadProbe, DhcpDiscoverLoadReport, DhcpRogueServerOutcome,
        DhcpRogueServerProbe, DhcpRogueServerReport, DhcpServerFinalResponse, DhcpServerLease,
        DhcpServerScope,
    },
};
#[cfg(target_os = "linux")]
use serde::Serialize;

#[cfg(target_os = "linux")]
use crate::{
    ActiveOutcome, DhcpServerResponse, Error, MacText, OutputFormat,
    interface_view::InterfaceView,
    preflight::require_acknowledgements,
    report_common::{
        self, CapturedFrameView, Evidence, LimitsView, ProbeHeader, QualityView, SendMode,
        map_entries,
    },
};
use crate::{DhcpDiscoverLoadArgs, DhcpRogueServerArgs, runner::define_interface_probe};

#[cfg(target_os = "linux")]
const LOAD_LIMITATION: &str = "Kernel send acceptance proves only that the exact bounded Discover sequence entered the selected interface; correlated Offers are unauthenticated and silence does not prove DHCP snooping or rate limiting";
#[cfg(target_os = "linux")]
const SERVER_LIMITATION: &str = "The report covers one exact client transaction and one fixed lease only; socket acceptance does not prove client configuration, persistence, or reachability, and no unlisted client or address is served";

define_interface_probe! {
    run: run_load,
    runner: DhcpLoadRunner,
    args: DhcpDiscoverLoadArgs,
    operation: "dhcp_discover_load",
    plan: DhcpDiscoverLoadProbe,
    report: DhcpDiscoverLoadReport,
    prepare: |options, info, limits| {
        require_acknowledgements(
            options.allow_dhcp_load,
            options.dedicated_interface,
            "DHCP Discover load assessment",
        )?;
        let source_mac = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        DhcpDiscoverLoadProbe::new(
            source_mac,
            crate::dhcp_probe::transaction()?,
            options.identities,
            limits,
        )
        .map_err(Error::encoding)
    },
    open: |options, helper, info, plan, deadline, cancelled| {
        let acknowledgement = l2_active_linux::ActiveAssessmentAcknowledgement::new(
            options.allow_dhcp_load,
            options.dedicated_interface,
        )?;
        l2_active_linux::HelperLink::open_dhcp_discover_load(
            helper,
            &options.scope.interface,
            info,
            plan,
            acknowledgement,
            deadline,
            cancelled,
        )
    },
    write: |options, info, plan, report, close_error, format, output| {
        let status = load_status(
            report.summary().sent_packets(),
            plan.identity_count(),
            !report.observations().is_empty(),
        );
        let header = ProbeHeader {
            operation: "dhcp_discover_load",
            status,
            evidence: Evidence::Observed,
            interface: &options.scope.interface,
            vlan: info.vlan(),
            limits: plan.limits(),
            summary: report.summary(),
            send_mode: SendMode::Burst(u32::from(plan.identity_count())),
            close_error,
            limitation: LOAD_LIMITATION,
        };
        report_common::write_standard_probe(
            "DHCP Discover load",
            &header,
            format,
            output,
            |output| write_load_details(plan, report, output),
            || build_load_json(plan, report),
        )
    },
}

#[cfg(target_os = "linux")]
fn write_load_details(
    plan: &DhcpDiscoverLoadProbe,
    report: &DhcpDiscoverLoadReport,
    output: &mut impl Write,
) -> Result<(), Error> {
    writeln!(
        output,
        "Authorized identities: {}  correlated offers: {}  unmatched candidates: {}",
        plan.identity_count(),
        report.observations().len(),
        report.unmatched_packets(),
    )
    .map_err(Error::Output)?;
    for (index, client) in plan.clients().iter().enumerate() {
        writeln!(
            output,
            "Client {index}: {}  transaction {}",
            MacText(client.source_mac().bytes()),
            client.transaction(),
        )
        .map_err(Error::Output)?;
    }
    for offer in report.observations() {
        writeln!(
            output,
            "Offer for client {}: server {}  address {}  lease {}s",
            offer.identity_index(),
            offer.server_identifier(),
            offer.offered_address(),
            offer.lease_seconds(),
        )
        .map_err(Error::Output)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn build_load_json(
    plan: &DhcpDiscoverLoadProbe,
    report: &DhcpDiscoverLoadReport,
) -> Result<(LoadScope, LoadBody), Error> {
    Ok((
        LoadScope {
            source_mac: MacText(plan.source_mac().bytes()),
            identity_count: plan.identity_count(),
            transaction_seed: plan.transaction_seed().get(),
        },
        LoadBody {
            clients: map_entries(plan.clients(), |client| {
                Ok(LoadClient {
                    source_mac: MacText(client.source_mac().bytes()),
                    transaction: client.transaction().get(),
                })
            })?,
            offers: map_entries(report.observations(), |offer| {
                Ok(LoadOffer {
                    identity_index: offer.identity_index(),
                    server_identifier: offer.server_identifier(),
                    offered_address: offer.offered_address(),
                    lease_seconds: offer.lease_seconds(),
                    evidence: CapturedFrameView::new(offer.frame())?,
                })
            })?,
            unmatched_packets: report.unmatched_packets(),
        },
    ))
}

#[cfg(target_os = "linux")]
const fn load_status(sent_packets: u32, identity_count: u8, offers_observed: bool) -> &'static str {
    if sent_packets < identity_count as u32 {
        "transmission_incomplete"
    } else if offers_observed {
        "offers_observed"
    } else {
        "sequence_submitted"
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::load_status;

    #[test]
    fn load_status_never_overclaims_an_incomplete_sequence() {
        assert_eq!(load_status(3, 4, false), "transmission_incomplete");
        assert_eq!(load_status(4, 4, false), "sequence_submitted");
        assert_eq!(load_status(4, 4, true), "offers_observed");
    }
}

define_interface_probe! {
    run: run_server,
    runner: DhcpServerRunner,
    args: DhcpRogueServerArgs,
    operation: "dhcp_server_assess",
    plan: DhcpRogueServerProbe,
    report: DhcpRogueServerReport,
    prepare: |options, info, limits| {
        require_acknowledgements(
            options.allow_dhcp_server,
            options.dedicated_interface,
            "DHCP server assessment",
        )?;
        // This simultaneously proves the server address is assigned and the one offered
        // address belongs to a directly connected route on the selected interface
        let server_ip =
            l2_active_linux::select_arp_source(info, Some(options.server_ip), options.offered_ip)
                .map_err(Error::Scope)?;
        let server_mac = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let scope =
            DhcpServerScope::new(server_mac, server_ip, options.client_mac, options.transaction)
                .map_err(Error::encoding)?;
        let lease = DhcpServerLease::new(
            options.offered_ip,
            options.subnet_mask,
            options.router,
            options.dns_server,
            options.lease_seconds,
            options.renew_seconds,
            &options.domain,
        )
        .map_err(Error::encoding)?;
        let final_response = match options.final_response {
            DhcpServerResponse::Ack => DhcpServerFinalResponse::Ack,
            DhcpServerResponse::Nak => DhcpServerFinalResponse::Nak,
        };
        DhcpRogueServerProbe::new(scope, lease, final_response, limits).map_err(Error::encoding)
    },
    open: |options, helper, info, plan, deadline, cancelled| {
        let acknowledgement = l2_active_linux::ActiveAssessmentAcknowledgement::new(
            options.allow_dhcp_server,
            options.dedicated_interface,
        )?;
        l2_active_linux::HelperLink::open_dhcp_rogue_server(
            helper,
            &options.scope.interface,
            info,
            plan,
            acknowledgement,
            deadline,
            cancelled,
        )
    },
    write: |options, info, plan, report, close_error, format, output| {
        write_server(options, info, plan, report, close_error, format, output)
    },
}

#[cfg(target_os = "linux")]
mod server_output {
    use super::{CapturedFrameView, MacText, Serialize};

    #[derive(Serialize)]
    pub(super) struct LoadScope {
        pub source_mac: MacText,
        pub identity_count: u8,
        pub transaction_seed: u32,
    }

    #[derive(Serialize)]
    pub(super) struct LoadClient {
        pub source_mac: MacText,
        pub transaction: u32,
    }

    #[derive(Serialize)]
    pub(super) struct LoadOffer {
        pub identity_index: u8,
        pub server_identifier: std::net::Ipv4Addr,
        pub offered_address: std::net::Ipv4Addr,
        pub lease_seconds: u32,
        pub evidence: CapturedFrameView,
    }

    #[derive(Serialize)]
    pub(super) struct LoadBody {
        pub clients: Vec<LoadClient>,
        pub offers: Vec<LoadOffer>,
        pub unmatched_packets: u32,
    }
}

#[cfg(target_os = "linux")]
use server_output::{LoadBody, LoadClient, LoadOffer, LoadScope};

#[cfg(target_os = "linux")]
fn write_server(
    options: &DhcpRogueServerArgs,
    info: &l2_active_linux::InterfaceInfo,
    plan: &DhcpRogueServerProbe,
    report: &DhcpRogueServerReport,
    close_error: Option<&io::Error>,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let outcome = server_outcome(report, close_error);
    let status = server_status(report.outcome());
    let representative = representative_summary(report);
    let interface = InterfaceView::new(
        options.scope.interface.name(),
        representative.interface(),
        info.vlan(),
    );
    match format {
        OutputFormat::Text => {
            write_server_text(
                options,
                plan,
                report,
                close_error,
                &interface,
                outcome,
                status,
                output,
            )?;
        }
        OutputFormat::Json => {
            write_server_json(
                plan,
                report,
                close_error,
                interface,
                outcome,
                status,
                output,
            )?;
        }
    }
    Ok(outcome)
}

#[cfg(target_os = "linux")]
#[expect(
    clippy::too_many_arguments,
    reason = "text renderer receives precomputed status and outcome alongside scoped report data"
)]
fn write_server_text(
    options: &DhcpRogueServerArgs,
    plan: &DhcpRogueServerProbe,
    report: &DhcpRogueServerReport,
    close_error: Option<&io::Error>,
    interface: &InterfaceView<'_>,
    outcome: ActiveOutcome,
    status: &'static str,
    output: &mut impl Write,
) -> Result<(), Error> {
    writeln!(
        output,
        "DHCP server assessment on {}: {status}  completion: {}",
        options.scope.interface.name().escape_debug(),
        report_common::completion_name(outcome),
    )
    .map_err(Error::Output)?;
    interface.write_text(output)?;
    writeln!(
        output,
        "Server: {} ({})  client: {}  transaction: {}  fixed lease: {}  terminal: {}",
        plan.scope().server_ip(),
        MacText(plan.scope().server_mac().bytes()),
        MacText(plan.scope().client_mac().bytes()),
        plan.scope().transaction(),
        plan.lease().address(),
        terminal_name(plan.final_response()),
    )
    .map_err(Error::Output)?;
    let (discovery_close, offer_close, request_close, final_close) =
        phase_close_errors(report, close_error);
    write_server_phase(
        "Discover wait",
        Some(report.discovery()),
        discovery_close,
        output,
    )?;
    write_server_phase("Offer send", report.offer(), offer_close, output)?;
    write_server_phase("Request wait", report.request(), request_close, output)?;
    write_server_phase(
        "Terminal send",
        report.final_response(),
        final_close,
        output,
    )?;
    writeln!(output, "{SERVER_LIMITATION}").map_err(Error::Output)
}

#[cfg(target_os = "linux")]
fn write_server_json(
    plan: &DhcpRogueServerProbe,
    report: &DhcpRogueServerReport,
    close_error: Option<&io::Error>,
    interface: InterfaceView<'_>,
    outcome: ActiveOutcome,
    status: &'static str,
    output: &mut impl Write,
) -> Result<(), Error> {
    let (discovery_close, offer_close, request_close, final_close) =
        phase_close_errors(report, close_error);
    let value = ServerReport {
        operation: "dhcp_server_assess",
        status,
        completion: report_common::completion_name(outcome),
        scope: ServerScope {
            interface,
            server_mac: MacText(plan.scope().server_mac().bytes()),
            server_ip: plan.scope().server_ip(),
            client_mac: MacText(plan.scope().client_mac().bytes()),
            transaction: plan.scope().transaction().get(),
            offered_ip: plan.lease().address(),
            subnet_mask: plan.lease().subnet_mask(),
            router: plan.lease().router(),
            dns_server: plan.lease().dns_server(),
            lease_seconds: plan.lease().lease_seconds(),
            renew_seconds: plan.lease().renew_seconds(),
            domain: plan.lease().domain(),
            terminal_response: terminal_name(plan.final_response()),
        },
        limits: LimitsView::new(plan.limits()),
        phases: ServerPhases {
            discovery: QualityView::new(report.discovery(), discovery_close),
            offer: report
                .offer()
                .map(|summary| QualityView::new(summary, offer_close)),
            request: report
                .request()
                .map(|summary| QualityView::new(summary, request_close)),
            final_response: report
                .final_response()
                .map(|summary| QualityView::new(summary, final_close)),
        },
        evidence: ServerEvidence {
            discover: report
                .discover_frame()
                .map(CapturedFrameView::new)
                .transpose()?,
            request: report
                .request_frame()
                .map(CapturedFrameView::new)
                .transpose()?,
        },
        limitation: SERVER_LIMITATION,
    };
    crate::safe_json::write_compact_line(output, &value)
}

#[cfg(target_os = "linux")]
fn write_server_phase(
    label: &str,
    summary: Option<&RunSummary>,
    close_error: Option<&io::Error>,
    output: &mut impl Write,
) -> Result<(), Error> {
    let Some(summary) = summary else {
        writeln!(output, "{label}: not reached").map_err(Error::Output)?;
        return Ok(());
    };
    writeln!(
        output,
        "{label}: stop {}  sent {}  captured {}",
        report_common::stop_name(summary.stop_reason()),
        summary.sent_packets(),
        summary.received_packets(),
    )
    .map_err(Error::Output)?;
    report_common::write_text_quality(summary, close_error, output)
}

// Attach helper cleanup errors to the last phase that actually executed
#[cfg(target_os = "linux")]
const fn phase_close_errors<'a>(
    report: &DhcpRogueServerReport,
    close_error: Option<&'a io::Error>,
) -> (
    Option<&'a io::Error>,
    Option<&'a io::Error>,
    Option<&'a io::Error>,
    Option<&'a io::Error>,
) {
    if report.final_response().is_some() {
        (None, None, None, close_error)
    } else if report.request().is_some() {
        (None, None, close_error, None)
    } else if report.offer().is_some() {
        (None, close_error, None, None)
    } else {
        (close_error, None, None, None)
    }
}

#[cfg(target_os = "linux")]
fn representative_summary(report: &DhcpRogueServerReport) -> &RunSummary {
    report
        .final_response()
        .or_else(|| report.request())
        .or_else(|| report.offer())
        .unwrap_or_else(|| report.discovery())
}

#[cfg(target_os = "linux")]
fn server_outcome(
    report: &DhcpRogueServerReport,
    close_error: Option<&io::Error>,
) -> ActiveOutcome {
    let summaries = [
        Some(report.discovery()),
        report.offer(),
        report.request(),
        report.final_response(),
    ];
    if summaries
        .into_iter()
        .flatten()
        .any(|summary| summary.stop_reason() == StopReason::Cancelled)
    {
        return ActiveOutcome::Cancelled;
    }
    if close_error.is_some()
        || !matches!(
            report.outcome(),
            DhcpRogueServerOutcome::Acknowledged | DhcpRogueServerOutcome::Rejected
        )
        || report.discover_frame().is_none()
        || report.request_frame().is_none()
        || !summaries.into_iter().flatten().all(phase_quality_complete)
    {
        return ActiveOutcome::Incomplete;
    }
    ActiveOutcome::Completed
}

#[cfg(target_os = "linux")]
fn phase_quality_complete(summary: &RunSummary) -> bool {
    let capture_sampling_complete = if summary.send_attempted() && summary.received_packets() == 0 {
        // A send-only phase has pre-send accounting but intentionally performs no
        // receive/backlog sample; the adjacent listen phases retain capture quality
        summary.sent_packets() == 1
            && summary.capture_loss().is_none()
            && summary.capture_backlog().is_none()
    } else {
        summary.capture_loss() == Some(0) && summary.capture_backlog() == Some(false)
    };
    !report_common::has_errors(summary)
        && capture_sampling_complete
        && summary.truncated_packets() == 0
        && summary.unscoped_packets() == 0
        && summary.total_received_packets().is_some()
        && summary.total_received_bytes().is_some()
}

#[cfg(target_os = "linux")]
const fn server_status(outcome: DhcpRogueServerOutcome) -> &'static str {
    match outcome {
        DhcpRogueServerOutcome::NoDiscover => "no_matching_discover",
        DhcpRogueServerOutcome::OfferNotSent => "offer_not_submitted",
        DhcpRogueServerOutcome::NoRequest => "no_matching_request",
        DhcpRogueServerOutcome::FinalResponseNotSent => "terminal_response_not_submitted",
        DhcpRogueServerOutcome::Acknowledged => "ack_submitted",
        DhcpRogueServerOutcome::Rejected => "nak_submitted",
    }
}

#[cfg(target_os = "linux")]
const fn terminal_name(response: DhcpServerFinalResponse) -> &'static str {
    match response {
        DhcpServerFinalResponse::Ack => "ack",
        DhcpServerFinalResponse::Nak => "nak",
    }
}

#[cfg(target_os = "linux")]
#[derive(Serialize)]
struct ServerReport<'a> {
    operation: &'static str,
    status: &'static str,
    completion: &'static str,
    scope: ServerScope<'a>,
    limits: LimitsView,
    phases: ServerPhases,
    evidence: ServerEvidence,
    limitation: &'static str,
}

#[cfg(target_os = "linux")]
#[derive(Serialize)]
struct ServerScope<'a> {
    #[serde(flatten)]
    interface: InterfaceView<'a>,
    server_mac: MacText,
    server_ip: std::net::Ipv4Addr,
    client_mac: MacText,
    transaction: u32,
    offered_ip: std::net::Ipv4Addr,
    subnet_mask: std::net::Ipv4Addr,
    router: std::net::Ipv4Addr,
    dns_server: std::net::Ipv4Addr,
    lease_seconds: u32,
    renew_seconds: u32,
    domain: &'a str,
    terminal_response: &'static str,
}

#[cfg(target_os = "linux")]
#[derive(Serialize)]
struct ServerPhases {
    discovery: QualityView,
    offer: Option<QualityView>,
    request: Option<QualityView>,
    final_response: Option<QualityView>,
}

#[cfg(target_os = "linux")]
#[derive(Serialize)]
struct ServerEvidence {
    discover: Option<CapturedFrameView>,
    request: Option<CapturedFrameView>,
}

#[cfg(all(test, target_os = "linux"))]
mod server_output_tests {
    use super::*;
    use l2_active::{
        Limits,
        dhcp::{DhcpRogueServerProbe, DhcpServerFinalResponse, DhcpServerLease, DhcpServerScope},
    };
    use l2_active_linux::InterfaceSelector;
    use l2_core::MacAddress;
    use std::sync::atomic::AtomicBool;
    use std::{net::Ipv4Addr, num::NonZeroU32, time::Duration};

    #[test]
    fn cleanup_error_is_reported_on_last_existing_phase_when_terminal_phase_is_absent()
    -> Result<(), Box<dyn std::error::Error>> {
        let limits = Limits::new(Duration::from_millis(20), 8, 4096)?;
        let scope = DhcpServerScope::new(
            MacAddress::new([2, 0, 0, 0, 0, 1])?,
            Ipv4Addr::new(192, 0, 2, 1),
            MacAddress::new([2, 0, 0, 0, 0, 2])?,
            NonZeroU32::new(7).ok_or("zero transaction")?,
        )?;
        let lease = DhcpServerLease::new(
            Ipv4Addr::new(192, 0, 2, 50),
            Ipv4Addr::new(255, 255, 255, 0),
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(192, 0, 2, 53),
            3_600,
            1_800,
            "assessment.test",
        )?;
        let probe = DhcpRogueServerProbe::new(scope, lease, DhcpServerFinalResponse::Ack, limits)?;
        let mut link = crate::test_support::Link::new(Vec::new(), Some(0))?;
        let report = probe.run(&mut link, &AtomicBool::new(false))?;
        assert!(report.final_response().is_none());

        let close_error = io::Error::other("helper exited abnormally");
        let selector = InterfaceSelector::new("eth0")?;
        let interface = InterfaceView::new(selector.name(), report.discovery().interface(), None);
        let mut json_buf = Vec::new();
        write_server_json(
            &probe,
            &report,
            Some(&close_error),
            interface,
            ActiveOutcome::Incomplete,
            "inconclusive",
            &mut json_buf,
        )?;
        let value: serde_json::Value = serde_json::from_slice(&json_buf)?;
        assert_eq!(
            value
                .pointer("/phases/discovery/cleanup/confirmed")
                .and_then(serde_json::Value::as_bool),
            Some(false)
        );
        assert!(
            value
                .pointer("/phases/discovery/cleanup/error")
                .and_then(serde_json::Value::as_str)
                .is_some()
        );
        Ok(())
    }

    #[test]
    fn server_json_escapes_bidi_and_c1_controls() -> Result<(), Box<dyn std::error::Error>> {
        let limits = Limits::new(Duration::from_millis(20), 8, 4096)?;
        let scope = DhcpServerScope::new(
            MacAddress::new([2, 0, 0, 0, 0, 1])?,
            Ipv4Addr::new(192, 0, 2, 1),
            MacAddress::new([2, 0, 0, 0, 0, 2])?,
            NonZeroU32::new(7).ok_or("zero transaction")?,
        )?;
        let lease = DhcpServerLease::new(
            Ipv4Addr::new(192, 0, 2, 50),
            Ipv4Addr::new(255, 255, 255, 0),
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(192, 0, 2, 53),
            3_600,
            1_800,
            "assessment.test",
        )?;
        let probe = DhcpRogueServerProbe::new(scope, lease, DhcpServerFinalResponse::Ack, limits)?;
        let mut link = crate::test_support::Link::new(Vec::new(), Some(0))?;
        let report = probe.run(&mut link, &AtomicBool::new(false))?;
        let close_error = io::Error::other("dirty\u{202e}\u{0085}close");
        let selector = InterfaceSelector::new("eth0")?;
        let interface = InterfaceView::new(selector.name(), report.discovery().interface(), None);
        let mut json_buf = Vec::new();
        write_server_json(
            &probe,
            &report,
            Some(&close_error),
            interface,
            ActiveOutcome::Incomplete,
            "inconclusive",
            &mut json_buf,
        )?;
        let text = String::from_utf8(json_buf)?;
        assert!(!text.contains('\u{202e}'), "{text}");
        assert!(!text.contains('\u{0085}'), "{text}");
        assert!(text.contains("\\u202e"), "{text}");
        assert!(text.contains("\\u0085"), "{text}");
        Ok(())
    }
}
