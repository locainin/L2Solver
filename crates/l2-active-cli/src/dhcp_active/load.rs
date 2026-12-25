//! Finite DHCP Discover load runner and output formatting

#[cfg(target_os = "linux")]
use std::io::Write;

#[cfg(target_os = "linux")]
use l2_active::dhcp::{DhcpDiscoverLoadProbe, DhcpDiscoverLoadReport};
#[cfg(target_os = "linux")]
use serde::Serialize;

use crate::{DhcpDiscoverLoadArgs, runner::define_interface_probe};
#[cfg(target_os = "linux")]
use crate::{
    Error, MacText,
    preflight::require_acknowledgements,
    report_common::{self, CapturedFrameView, Evidence, ProbeHeader, SendMode, map_entries},
};

#[cfg(all(test, target_os = "linux"))]
#[path = "../../tests/dhcp_active/load.rs"]
mod tests;

#[cfg(target_os = "linux")]
const LOAD_LIMITATION: &str = "Kernel send acceptance proves only that the exact bounded Discover sequence entered the selected interface; correlated Offers are unauthenticated and silence does not prove DHCP snooping or rate limiting";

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

#[cfg(target_os = "linux")]
#[derive(Serialize)]
struct LoadScope {
    source_mac: MacText,
    identity_count: u8,
    transaction_seed: u32,
}

#[cfg(target_os = "linux")]
#[derive(Serialize)]
struct LoadClient {
    source_mac: MacText,
    transaction: u32,
}

#[cfg(target_os = "linux")]
#[derive(Serialize)]
struct LoadOffer {
    identity_index: u8,
    server_identifier: std::net::Ipv4Addr,
    offered_address: std::net::Ipv4Addr,
    lease_seconds: u32,
    evidence: CapturedFrameView,
}

#[cfg(target_os = "linux")]
#[derive(Serialize)]
struct LoadBody {
    clients: Vec<LoadClient>,
    offers: Vec<LoadOffer>,
    unmatched_packets: u32,
}
