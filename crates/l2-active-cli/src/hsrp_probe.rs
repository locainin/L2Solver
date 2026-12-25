//! Execute the bounded `HSRPv1` maximum-priority Active-role assessment

use std::io::{self, Read};

#[cfg(target_os = "linux")]
use crate::preflight::require_acknowledgements;
use crate::{Error, HsrpClaimActiveArgs, runner::define_interface_probe};

define_interface_probe! {
    run: run,
    runner: HsrpRunner,
    args: HsrpClaimActiveArgs,
    operation: "hsrp_claim_active",
    plan: l2_active::first_hop::hsrp::HsrpActiveProbe,
    report: l2_active::first_hop::hsrp::HsrpReport,
    prepare: |options, info, limits| {
        require_acknowledgements(
            options.allow_active_claim,
            options.dedicated_interface,
            "HSRP Active-role assessment",
        )?;
        let source_mac = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let source_ip =
            l2_active_linux::select_arp_source(info, options.source_ip, options.virtual_ip)
                .map_err(Error::Scope)?;
        l2_active::first_hop::hsrp::HsrpActiveProbe::new(
            source_mac,
            source_ip,
            options.virtual_ip,
            options.group,
            authentication_file(options.authentication_file.as_deref())?,
            limits,
        )
        .map_err(Error::encoding)
    },
    open: |options, helper, info, plan, deadline, cancelled| {
        l2_active_linux::HelperLink::open_hsrp_active_probe(
            helper,
            &options.scope.interface,
            info,
            plan,
            deadline,
            cancelled,
        )
    },
    write: |options, info, plan, report, close_error, format, output| {
        let context = crate::listen_output::collection::Context::active(
            &options.scope.interface,
            info.vlan(),
            plan.limits(),
            close_error,
        );
        crate::first_hop_output::write_hsrp_probe(&context, plan, report, format, output)
    },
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
