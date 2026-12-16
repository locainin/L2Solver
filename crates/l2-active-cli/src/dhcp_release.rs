//! Execute one explicitly scoped `DHCPRELEASE` lease-control assessment

use std::{
    io::{self, Write},
    sync::atomic::AtomicBool,
};

use serde::Serialize;

use crate::{
    ActiveOutcome, DhcpReleaseArgs, Error, MacText, OutputFormat,
    preflight::require_acknowledgements,
    report_common::{self, Evidence, ProbeHeader, SendMode},
    runner::{InterfaceProbe, run_interface_probe},
};

const LIMITATION: &str = "Kernel send acceptance proves only that the exact DHCPRELEASE entered the selected interface; DHCP does not acknowledge RELEASE, so server-side lease removal must be verified independently";

pub fn run(
    options: &DhcpReleaseArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&DhcpReleaseRunner(options), format, cancelled, output)
}

struct DhcpReleaseRunner<'a>(&'a DhcpReleaseArgs);

impl InterfaceProbe for DhcpReleaseRunner<'_> {
    fn operation(&self) -> &'static str {
        "dhcp_release"
    }
    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }
    #[cfg(target_os = "linux")]
    type Plan = l2_active::dhcp::DhcpReleaseProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::RunSummary;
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
            self.0.allow_lease_release,
            self.0.dedicated_interface,
            "DHCPRELEASE",
        )?;
        // The route check simultaneously proves that the selected client address is assigned
        // and that the server is directly reachable through this interface
        let client_ip =
            l2_active_linux::select_arp_source(info, Some(self.0.client_ip), self.0.server_ip)
                .map_err(Error::Scope)?;
        let source_mac = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        l2_active::dhcp::DhcpReleaseProbe::new(
            source_mac,
            client_ip,
            self.0.server_mac,
            self.0.server_ip,
            crate::dhcp_probe::transaction()?,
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
        l2_active_linux::HelperLink::open_dhcp_release(
            helper,
            &self.0.interface,
            info,
            plan,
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
        let submitted = report.sent_packets() == 1 && !report_common::has_errors(report);
        let status = if submitted {
            "release_submitted"
        } else {
            "inconclusive"
        };
        let header = ProbeHeader {
            operation: "dhcp_release",
            status,
            evidence: if submitted {
                Evidence::Observed
            } else {
                Evidence::Inconclusive
            },
            interface: &self.0.interface,
            vlan: info.vlan(),
            limits: plan.limits(),
            summary: report,
            send_mode: SendMode::SendOnly,
            close_error,
            limitation: LIMITATION,
        };
        report_common::write_probe(
            &header,
            format,
            output,
            |scope, outcome, output| {
                report_common::write_probe_header(
                    "DHCP release",
                    scope,
                    status,
                    outcome,
                    report,
                    output,
                )?;
                writeln!(
                    output,
                    "Client: {}  server: {} ({})",
                    plan.client_ip(),
                    plan.server_ip(),
                    MacText(plan.server_mac().bytes()),
                )
                .map_err(Error::Output)?;
                report_common::write_text_quality(report, close_error, output)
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
    }
}

#[derive(Serialize)]
struct Scope {
    client_ip: std::net::Ipv4Addr,
    server_ip: std::net::Ipv4Addr,
    server_mac: MacText,
}

#[derive(Serialize)]
struct Body {
    server_acknowledgement: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use l2_active::{Limits, PreSendUsage, dhcp::DhcpReleaseProbe};
    use l2_onpath::MacAddress;
    use std::{net::Ipv4Addr, num::NonZeroU32, time::Duration};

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
