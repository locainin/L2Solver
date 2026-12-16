//! Execute finite DHCP load and one-client server assessments

use std::{
    io::{self, Write},
    num::NonZeroU32,
    sync::atomic::AtomicBool,
};

use l2_active::dhcp::{
    DhcpDiscoverLoadProbe, DhcpDiscoverLoadReport, DhcpRogueServerOutcome, DhcpRogueServerProbe,
    DhcpRogueServerReport, DhcpServerFinalResponse, DhcpServerLease, DhcpServerScope,
};
use l2_active::{RunSummary, StopReason};
use serde::Serialize;

use crate::{
    ActiveOutcome, DhcpDiscoverLoadArgs, DhcpRogueServerArgs, DhcpServerResponse, Error, MacText,
    OutputFormat,
    interface_view::InterfaceView,
    preflight::require_acknowledgements,
    report_common::{
        self, CapturedFrameView, Evidence, LimitsView, ProbeHeader, QualityView, SendMode,
        map_entries,
    },
    runner::{InterfaceProbe, run_interface_probe},
};

const LOAD_LIMITATION: &str = "Kernel send acceptance proves only that the exact bounded Discover sequence entered the selected interface; correlated Offers are unauthenticated and silence does not prove DHCP snooping or rate limiting";
const SERVER_LIMITATION: &str = "The report covers one exact client transaction and one fixed lease only; socket acceptance does not prove client configuration, persistence, or reachability, and no unlisted client or address is served";

pub fn run_load(
    options: &DhcpDiscoverLoadArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&DhcpLoadRunner(options), format, cancelled, output)
}

pub fn run_server(
    options: &DhcpRogueServerArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&DhcpServerRunner(options), format, cancelled, output)
}

struct DhcpLoadRunner<'a>(&'a DhcpDiscoverLoadArgs);

impl InterfaceProbe for DhcpLoadRunner<'_> {
    fn operation(&self) -> &'static str {
        "dhcp_discover_load"
    }
    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }
    #[cfg(target_os = "linux")]
    type Plan = DhcpDiscoverLoadProbe;
    #[cfg(target_os = "linux")]
    type Report = DhcpDiscoverLoadReport;
    #[cfg(target_os = "linux")]
    fn session(&self) -> &crate::SessionArgs {
        &self.0.session
    }
    #[cfg(target_os = "linux")]
    fn prepare(
        &self,
        info: &l2_active_linux::InterfaceInfo,
        limits: l2_active::Limits,
    ) -> Result<Self::Plan, Error> {
        require_acknowledgements(
            self.0.allow_dhcp_load,
            self.0.dedicated_interface,
            "DHCP Discover load assessment",
        )?;
        let source_mac = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        DhcpDiscoverLoadProbe::new(
            source_mac,
            crate::dhcp_probe::transaction()?,
            self.0.identities,
            limits,
        )
        .map_err(|error| Error::Encoding(io::Error::other(error)))
    }
    #[cfg(target_os = "linux")]
    fn open(
        &self,
        helper: &std::path::Path,
        info: &l2_active_linux::InterfaceInfo,
        plan: &Self::Plan,
        deadline: std::time::Instant,
        cancelled: &AtomicBool,
    ) -> io::Result<l2_active_linux::HelperLink> {
        let acknowledgement = l2_active_linux::ActiveAssessmentAcknowledgement::new(
            self.0.allow_dhcp_load,
            self.0.dedicated_interface,
        )?;
        l2_active_linux::HelperLink::open_dhcp_discover_load(
            helper,
            &self.0.interface,
            info,
            plan,
            acknowledgement,
            deadline,
            cancelled,
        )
    }
    #[cfg(target_os = "linux")]
    fn collect(
        &self,
        plan: &Self::Plan,
        link: &mut l2_active_linux::HelperLink,
        cancelled: &AtomicBool,
        deadline: std::time::Instant,
    ) -> Result<Self::Report, l2_active::RunError> {
        plan.run_until(link, cancelled, deadline)
    }
    #[cfg(target_os = "linux")]
    fn write(
        &self,
        info: &l2_active_linux::InterfaceInfo,
        plan: &Self::Plan,
        report: &Self::Report,
        close_error: Option<&io::Error>,
        format: OutputFormat,
        output: &mut impl Write,
    ) -> Result<ActiveOutcome, Error> {
        let status = load_status(
            report.summary().sent_packets(),
            plan.identity_count(),
            !report.observations().is_empty(),
        );
        let header = ProbeHeader {
            operation: "dhcp_discover_load",
            status,
            evidence: Evidence::Observed,
            interface: &self.0.interface,
            vlan: info.vlan(),
            limits: plan.limits(),
            summary: report.summary(),
            send_mode: SendMode::Burst(u32::from(plan.identity_count())),
            close_error,
            limitation: LOAD_LIMITATION,
        };
        report_common::write_probe(
            &header,
            format,
            output,
            |scope, outcome, output| {
                write_load_text(scope, outcome, status, plan, report, close_error, output)
            },
            || build_load_json(plan, report),
        )
    }
}

fn write_load_text(
    scope: &InterfaceView<'_>,
    outcome: ActiveOutcome,
    status: &'static str,
    plan: &DhcpDiscoverLoadProbe,
    report: &DhcpDiscoverLoadReport,
    close_error: Option<&io::Error>,
    output: &mut impl Write,
) -> Result<(), Error> {
    report_common::write_probe_header(
        "DHCP Discover load",
        scope,
        status,
        outcome,
        report.summary(),
        output,
    )?;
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
    report_common::write_text_quality(report.summary(), close_error, output)
}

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

const fn load_status(sent_packets: u32, identity_count: u8, offers_observed: bool) -> &'static str {
    if sent_packets < identity_count as u32 {
        "transmission_incomplete"
    } else if offers_observed {
        "offers_observed"
    } else {
        "sequence_submitted"
    }
}

#[cfg(test)]
mod tests {
    use super::load_status;

    #[test]
    fn load_status_never_overclaims_an_incomplete_sequence() {
        assert_eq!(load_status(3, 4, false), "transmission_incomplete");
        assert_eq!(load_status(4, 4, false), "sequence_submitted");
        assert_eq!(load_status(4, 4, true), "offers_observed");
    }
}

struct DhcpServerRunner<'a>(&'a DhcpRogueServerArgs);

impl InterfaceProbe for DhcpServerRunner<'_> {
    fn operation(&self) -> &'static str {
        "dhcp_server_assess"
    }
    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }
    #[cfg(target_os = "linux")]
    type Plan = DhcpRogueServerProbe;
    #[cfg(target_os = "linux")]
    type Report = DhcpRogueServerReport;
    #[cfg(target_os = "linux")]
    fn session(&self) -> &crate::SessionArgs {
        &self.0.session
    }
    #[cfg(target_os = "linux")]
    fn prepare(
        &self,
        info: &l2_active_linux::InterfaceInfo,
        limits: l2_active::Limits,
    ) -> Result<Self::Plan, Error> {
        require_acknowledgements(
            self.0.allow_dhcp_server,
            self.0.dedicated_interface,
            "DHCP server assessment",
        )?;
        // This simultaneously proves the server address is assigned and the one offered
        // address belongs to a directly connected route on the selected interface
        let server_ip =
            l2_active_linux::select_arp_source(info, Some(self.0.server_ip), self.0.offered_ip)
                .map_err(Error::Scope)?;
        let server_mac = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let transaction = NonZeroU32::new(self.0.transaction).ok_or_else(|| {
            Error::Scope(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DHCP server transaction must be nonzero",
            ))
        })?;
        let scope = DhcpServerScope::new(server_mac, server_ip, self.0.client_mac, transaction)
            .map_err(|error| Error::Encoding(io::Error::other(error)))?;
        let lease = DhcpServerLease::new(
            self.0.offered_ip,
            self.0.subnet_mask,
            self.0.router,
            self.0.dns_server,
            self.0.lease_seconds,
            self.0.renew_seconds,
            &self.0.domain,
        )
        .map_err(|error| Error::Encoding(io::Error::other(error)))?;
        let final_response = match self.0.final_response {
            DhcpServerResponse::Ack => DhcpServerFinalResponse::Ack,
            DhcpServerResponse::Nak => DhcpServerFinalResponse::Nak,
        };
        DhcpRogueServerProbe::new(scope, lease, final_response, limits)
            .map_err(|error| Error::Encoding(io::Error::other(error)))
    }
    #[cfg(target_os = "linux")]
    fn open(
        &self,
        helper: &std::path::Path,
        info: &l2_active_linux::InterfaceInfo,
        plan: &Self::Plan,
        deadline: std::time::Instant,
        cancelled: &AtomicBool,
    ) -> io::Result<l2_active_linux::HelperLink> {
        let acknowledgement = l2_active_linux::ActiveAssessmentAcknowledgement::new(
            self.0.allow_dhcp_server,
            self.0.dedicated_interface,
        )?;
        l2_active_linux::HelperLink::open_dhcp_rogue_server(
            helper,
            &self.0.interface,
            info,
            plan,
            acknowledgement,
            deadline,
            cancelled,
        )
    }
    #[cfg(target_os = "linux")]
    fn collect(
        &self,
        plan: &Self::Plan,
        link: &mut l2_active_linux::HelperLink,
        cancelled: &AtomicBool,
        deadline: std::time::Instant,
    ) -> Result<Self::Report, l2_active::RunError> {
        plan.run_until(link, cancelled, deadline)
    }
    #[cfg(target_os = "linux")]
    fn write(
        &self,
        info: &l2_active_linux::InterfaceInfo,
        plan: &Self::Plan,
        report: &Self::Report,
        close_error: Option<&io::Error>,
        format: OutputFormat,
        output: &mut impl Write,
    ) -> Result<ActiveOutcome, Error> {
        write_server(self.0, info, plan, report, close_error, format, output)
    }
}

#[derive(Serialize)]
struct LoadScope {
    source_mac: MacText,
    identity_count: u8,
    transaction_seed: u32,
}

#[derive(Serialize)]
struct LoadClient {
    source_mac: MacText,
    transaction: u32,
}

#[derive(Serialize)]
struct LoadOffer {
    identity_index: u8,
    server_identifier: std::net::Ipv4Addr,
    offered_address: std::net::Ipv4Addr,
    lease_seconds: u32,
    evidence: CapturedFrameView,
}

#[derive(Serialize)]
struct LoadBody {
    clients: Vec<LoadClient>,
    offers: Vec<LoadOffer>,
    unmatched_packets: u32,
}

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
        options.interface.name(),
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
        options.interface.name().escape_debug(),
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
    serde_json::to_writer(&mut *output, &value).map_err(Error::Json)?;
    writeln!(output).map_err(Error::Output)
}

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

fn representative_summary(report: &DhcpRogueServerReport) -> &RunSummary {
    report
        .final_response()
        .or_else(|| report.request())
        .or_else(|| report.offer())
        .unwrap_or_else(|| report.discovery())
}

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

const fn terminal_name(response: DhcpServerFinalResponse) -> &'static str {
    match response {
        DhcpServerFinalResponse::Ack => "ack",
        DhcpServerFinalResponse::Nak => "nak",
    }
}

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

#[derive(Serialize)]
struct ServerPhases {
    discovery: QualityView,
    offer: Option<QualityView>,
    request: Option<QualityView>,
    final_response: Option<QualityView>,
}

#[derive(Serialize)]
struct ServerEvidence {
    discover: Option<CapturedFrameView>,
    request: Option<CapturedFrameView>,
}

#[cfg(test)]
mod server_output_tests {
    use super::*;
    use l2_active::{
        Limits,
        dhcp::{DhcpRogueServerProbe, DhcpServerFinalResponse, DhcpServerLease, DhcpServerScope},
    };
    use l2_active_linux::InterfaceSelector;
    use l2_onpath::MacAddress;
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
}
