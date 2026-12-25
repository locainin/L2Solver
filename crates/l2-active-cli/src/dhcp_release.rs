//! Execute one explicitly scoped `DHCPRELEASE` lease-control assessment

#[cfg(target_os = "linux")]
use serde::Serialize;

use crate::{DhcpReleaseArgs, runner::define_interface_probe};
#[cfg(target_os = "linux")]
use crate::{
    Error, MacText,
    preflight::require_acknowledgements,
    report_common::{self, Evidence, ProbeHeader, SendMode},
};

#[cfg(target_os = "linux")]
const LIMITATION: &str = "Kernel send acceptance proves only that the exact DHCPRELEASE entered the selected interface; DHCP does not acknowledge RELEASE, so server-side lease removal must be verified independently";

define_interface_probe! {
    run: run,
    runner: DhcpReleaseRunner,
    args: DhcpReleaseArgs,
    operation: "dhcp_release",
    plan: l2_active::dhcp::DhcpReleaseProbe,
    report: l2_active::RunSummary,
    prepare: |options, info, limits| {
        require_acknowledgements(
            options.allow_lease_release,
            options.dedicated_interface,
            "DHCPRELEASE",
        )?;
        // The route check simultaneously proves that the selected client address is assigned
        // and that the server is directly reachable through this interface
        let client_ip =
            l2_active_linux::select_arp_source(info, Some(options.client_ip), options.server_ip)
                .map_err(Error::Scope)?;
        let source_mac = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        l2_active::dhcp::DhcpReleaseProbe::new(
            source_mac,
            client_ip,
            options.server_mac,
            options.server_ip,
            crate::dhcp_probe::transaction()?,
            limits,
        )
        .map_err(Error::encoding)
    },
    open: |options, helper, info, plan, deadline, cancelled| {
        l2_active_linux::HelperLink::open_dhcp_release(
            helper,
            &options.scope.interface,
            info,
            plan,
            deadline,
            cancelled,
        )
    },
    write: |options, info, plan, report, close_error, format, output| {
        let submitted = report.sent_packets() == 1 && !report_common::has_errors(report);
        let status = if submitted {
            "release_submitted"
        } else {
            "inconclusive"
        };
        let header = ProbeHeader {
            operation: "dhcp_release",
            status,
            evidence: Evidence::observed(submitted),
            interface: &options.scope.interface,
            vlan: info.vlan(),
            limits: plan.limits(),
            summary: report,
            send_mode: SendMode::SendOnly,
            close_error,
            limitation: LIMITATION,
        };
        report_common::write_standard_probe(
            "DHCP release",
            &header,
            format,
            output,
            |output| {
                writeln!(
                    output,
                    "Client: {}  server: {} ({})",
                    plan.client_ip(),
                    plan.server_ip(),
                    MacText(plan.server_mac().bytes()),
                )
                .map_err(Error::Output)
            },
            || {
                Ok((
                    Scope {
                        client_ip: plan.client_ip(),
                        server_ip: plan.server_ip(),
                        server_mac: MacText(plan.server_mac().bytes()),
                    },
                    Body {
                        server_acknowledgement: false,
                    },
                ))
            },
        )
    },
}

#[cfg(target_os = "linux")]
#[derive(Serialize)]
struct Scope {
    client_ip: std::net::Ipv4Addr,
    server_ip: std::net::Ipv4Addr,
    server_mac: MacText,
}

#[cfg(target_os = "linux")]
#[derive(Serialize)]
struct Body {
    server_acknowledgement: bool,
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::ActiveOutcome;
    use l2_active::{Limits, PreSendUsage, dhcp::DhcpReleaseProbe};
    use l2_core::MacAddress;
    use std::{io, net::Ipv4Addr, num::NonZeroU32, sync::atomic::AtomicBool, time::Duration};

    #[test]
    fn send_only_release_completes_when_accepted_and_stays_inconclusive_when_unsent()
    -> Result<(), Box<dyn std::error::Error>> {
        let limits = Limits::new(Duration::from_millis(50), 8, 4096)?;
        let probe = DhcpReleaseProbe::new(
            MacAddress::new([2, 0, 0, 0, 0, 1])?,
            Ipv4Addr::new(192, 0, 2, 10),
            MacAddress::new([2, 0, 0, 0, 0, 2])?,
            Ipv4Addr::new(192, 0, 2, 1),
            NonZeroU32::new(7).ok_or("zero transaction")?,
            limits,
        )?;

        let mut ok_link = crate::test_support::Link::new(Vec::new(), None)?;
        ok_link.pre_send = Some(PreSendUsage::new(0, 0));
        let ok_summary = probe.run(&mut ok_link, &AtomicBool::new(false))?;
        assert!(report_common::complete(
            &ok_summary,
            SendMode::SendOnly,
            None
        ));
        assert_eq!(
            report_common::outcome(&ok_summary, SendMode::SendOnly, Evidence::Observed, None),
            ActiveOutcome::Completed
        );

        let mut fail_link = crate::test_support::Link::new(Vec::new(), None)?;
        fail_link.send_error = Some(io::ErrorKind::BrokenPipe);
        let fail_summary = probe.run(&mut fail_link, &AtomicBool::new(false))?;
        assert_eq!(fail_summary.sent_packets(), 0);
        assert!(!report_common::complete(
            &fail_summary,
            SendMode::SendOnly,
            None
        ));
        Ok(())
    }
}
