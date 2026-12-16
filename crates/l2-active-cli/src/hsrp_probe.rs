//! Execute the bounded `HSRPv1` maximum-priority Active-role assessment

use std::{
    io::{self, Read, Write},
    sync::atomic::AtomicBool,
};

#[cfg(target_os = "linux")]
use crate::preflight::require_acknowledgements;
use crate::{
    ActiveOutcome, Error, HsrpClaimActiveArgs, OutputFormat,
    runner::{InterfaceProbe, run_interface_probe},
};

pub fn run(
    options: &HsrpClaimActiveArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&HsrpRunner(options), format, cancelled, output)
}

struct HsrpRunner<'a>(&'a HsrpClaimActiveArgs);

impl InterfaceProbe for HsrpRunner<'_> {
    fn operation(&self) -> &'static str {
        "hsrp_claim_active"
    }
    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }
    #[cfg(target_os = "linux")]
    type Plan = l2_active::first_hop::hsrp::HsrpActiveProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::first_hop::hsrp::HsrpReport;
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
            self.0.allow_active_claim,
            self.0.dedicated_interface,
            "HSRP Active-role assessment",
        )?;
        let source_mac = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let source_ip =
            l2_active_linux::select_arp_source(info, self.0.source_ip, self.0.virtual_ip)
                .map_err(Error::Scope)?;
        l2_active::first_hop::hsrp::HsrpActiveProbe::new(
            source_mac,
            source_ip,
            self.0.virtual_ip,
            self.0.group,
            authentication_file(self.0.authentication_file.as_deref())?,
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
        l2_active_linux::HelperLink::open_hsrp_active_probe(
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
        let context = crate::listen_output::collection::Context::active(
            &self.0.interface,
            info.vlan(),
            plan.limits(),
            close_error,
        );
        crate::first_hop_output::write_hsrp_probe(&context, plan, report, format, output)
    }
}

pub fn authentication_file(path: Option<&std::path::Path>) -> Result<[u8; 8], Error> {
    let Some(path) = path else {
        // Public HSRPv1 protocol default, not an operator-supplied secret
        return Ok(*b"cisco\0\0\0");
    };
    // Read at most nine bytes from the open descriptor so oversized files or /dev/zero cannot exhaust memory
    let file = std::fs::File::open(path).map_err(|error| {
        Error::Scope(io::Error::new(
            error.kind(),
            "cannot read HSRP authentication file",
        ))
    })?;
    let mut bytes = Vec::with_capacity(9);
    std::io::Read::take(file, 9)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            Error::Scope(io::Error::new(
                error.kind(),
                "cannot read HSRP authentication file",
            ))
        })?;
    if !(1..=8).contains(&bytes.len()) || !bytes.iter().all(|byte| (0x20..=0x7e).contains(byte)) {
        return Err(Error::Scope(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HSRP authentication must contain exactly 1 through 8 printable ASCII bytes",
        )));
    }
    let mut field = [0_u8; 8];
    if let Some(destination) = field.get_mut(..bytes.len()) {
        destination.copy_from_slice(&bytes);
    }
    Ok(field)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct TestCli {
        #[command(subcommand)]
        command: crate::ActiveCommand,
    }

    #[test]
    fn oversized_authentication_source_fails_closed_without_unbounded_reads()
    -> Result<(), Box<dyn std::error::Error>> {
        let parsed = TestCli::try_parse_from([
            "active",
            "hsrp",
            "claim-active",
            "--interface",
            "eth0",
            "--group",
            "1",
            "--virtual-ip",
            "192.0.2.1",
            "--authentication-file",
            "/dev/zero",
            "--allow-active-claim",
            "--dedicated-interface",
        ])?;
        let crate::ActiveCommand::Hsrp {
            command: crate::HsrpCommand::ClaimActive(args),
        } = parsed.command
        else {
            return Err("expected HSRP claim-active args".into());
        };
        assert!(matches!(
            authentication_file(args.authentication_file.as_deref()),
            Err(Error::Scope(ref err)) if err.kind() == io::ErrorKind::InvalidInput
        ));
        Ok(())
    }
}
