//! CLI parsing tests for IPv6 router-probe, `DHCPv6` probe-v6, and canary assess

use std::error::Error;

use clap::Parser;
use l2_active_cli::{
    ActiveCommand, CanaryCommand, CanaryExpectation, Cli, DhcpCommand, NdpCommand,
};

#[test]
fn parses_ndp_router_probe_with_allowlist() -> Result<(), Box<dyn Error>> {
    let parsed = Cli::try_parse_from([
        "l2solver-active",
        "ndp",
        "router-probe",
        "--interface",
        "eth0",
        "--expected-router",
        "02:11:22:33:44:55",
        "--expected-router",
        "02:aa:bb:cc:dd:ee",
    ])?;
    let ActiveCommand::Ndp {
        command: NdpCommand::RouterProbe(args),
    } = parsed.active.command
    else {
        return Err("expected ndp router-probe".into());
    };
    assert_eq!(args.interface.name(), "eth0");
    assert_eq!(args.expected_router.len(), 2);
    Ok(())
}

#[test]
fn parses_dhcp_probe_v6_with_allowlist() -> Result<(), Box<dyn Error>> {
    let parsed = Cli::try_parse_from([
        "l2solver-active",
        "dhcp",
        "probe-v6",
        "--interface",
        "eth0",
        "--expected-server",
        "02:11:22:33:44:55",
    ])?;
    let ActiveCommand::Dhcp {
        command: DhcpCommand::ProbeV6(args),
    } = parsed.active.command
    else {
        return Err("expected dhcp probe-v6".into());
    };
    assert_eq!(args.interface.name(), "eth0");
    assert_eq!(args.expected_server.len(), 1);
    Ok(())
}

#[test]
fn parses_canary_assess_defaults_and_flags() -> Result<(), Box<dyn Error>> {
    let parsed = Cli::try_parse_from([
        "l2solver-active",
        "canary",
        "assess",
        "--source-interface",
        "veth0",
        "--receive-interface",
        "veth1",
    ])?;
    let ActiveCommand::Canary {
        command: CanaryCommand::Assess(args),
    } = parsed.active.command
    else {
        return Err("expected canary assess".into());
    };
    assert_eq!(args.source_interface.name(), "veth0");
    assert_eq!(args.receive_interface.name(), "veth1");
    assert_eq!(args.expect, CanaryExpectation::Isolated);
    assert!(!args.unicast);

    let reachable = Cli::try_parse_from([
        "l2solver-active",
        "canary",
        "assess",
        "--source-interface",
        "veth0",
        "--receive-interface",
        "veth1",
        "--expect",
        "reachable",
        "--unicast",
    ])?;
    let ActiveCommand::Canary {
        command: CanaryCommand::Assess(args),
    } = reachable.active.command
    else {
        return Err("expected canary assess".into());
    };
    assert_eq!(args.expect, CanaryExpectation::Reachable);
    assert!(args.unicast);
    Ok(())
}
