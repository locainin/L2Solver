//! CLI parsing tests for IPv6 router-probe, `DHCPv6` probe-v6, and canary assess

use std::error::Error;

use clap::Parser;
use l2_active_cli::{
    ActiveCommand, CanaryCommand, CanaryExpectation, Cli, DhcpCommand, DhcpServerResponse,
    NdpCommand,
};

fn parse(args: &[&str]) -> Result<ActiveCommand, clap::Error> {
    let tokens = std::iter::once("l2solver-active").chain(args.iter().copied());
    Cli::try_parse_from(tokens).map(|cli| cli.active.command)
}

#[test]
fn parses_ndp_router_probe_with_allowlist() -> Result<(), Box<dyn Error>> {
    let ActiveCommand::Ndp {
        command: NdpCommand::RouterProbe(args),
    } = parse(&[
        "ndp",
        "router-probe",
        "--interface",
        "eth0",
        "--expected-router",
        "02:11:22:33:44:55",
        "--expected-router",
        "02:aa:bb:cc:dd:ee",
    ])?
    else {
        return Err("expected ndp router-probe".into());
    };
    assert_eq!(args.interface.name(), "eth0");
    assert_eq!(args.expected_router.len(), 2);
    Ok(())
}

#[test]
fn parses_dhcp_probe_v6_with_allowlist() -> Result<(), Box<dyn Error>> {
    let ActiveCommand::Dhcp {
        command: DhcpCommand::ProbeV6(args),
    } = parse(&[
        "dhcp",
        "probe-v6",
        "--interface",
        "eth0",
        "--expected-server",
        "02:11:22:33:44:55",
    ])?
    else {
        return Err("expected dhcp probe-v6".into());
    };
    assert_eq!(args.interface.name(), "eth0");
    assert_eq!(args.expected_server.len(), 1);
    Ok(())
}

const RELEASE_BASE: &[&str] = &[
    "dhcp",
    "release",
    "--interface",
    "eth0",
    "--client-ip",
    "192.0.2.10",
    "--server-ip",
    "192.0.2.1",
    "--server-mac",
    "02:11:22:33:44:55",
    "--allow-lease-release",
];

#[test]
fn parses_explicit_dhcp_release_scope() -> Result<(), Box<dyn Error>> {
    let mut tokens = RELEASE_BASE.to_vec();
    tokens.push("--dedicated-interface");
    let ActiveCommand::Dhcp {
        command: DhcpCommand::Release(args),
    } = parse(&tokens)?
    else {
        return Err("expected dhcp release".into());
    };
    assert_eq!(args.interface.name(), "eth0");
    assert_eq!(args.client_ip.to_string(), "192.0.2.10");
    assert_eq!(args.server_ip.to_string(), "192.0.2.1");
    assert_eq!(args.server_mac.bytes(), [2, 17, 34, 51, 68, 85]);
    assert!(args.allow_lease_release);
    assert!(args.dedicated_interface);
    Ok(())
}

#[test]
fn dhcp_release_requires_both_disruption_acknowledgements() {
    assert!(parse(RELEASE_BASE).is_err());
}

#[test]
fn parses_bounded_dhcp_discover_load() -> Result<(), Box<dyn Error>> {
    let ActiveCommand::Dhcp {
        command: DhcpCommand::Load(args),
    } = parse(&[
        "dhcp",
        "load",
        "--interface",
        "eth0",
        "--identities",
        "16",
        "--allow-dhcp-load",
        "--dedicated-interface",
    ])?
    else {
        return Err("expected dhcp load".into());
    };
    assert_eq!(args.interface.name(), "eth0");
    assert_eq!(args.identities, 16);
    assert!(args.allow_dhcp_load);
    assert!(args.dedicated_interface);
    Ok(())
}

#[test]
fn dhcp_discover_load_requires_both_acknowledgements_and_bounded_count() {
    assert!(
        parse(&[
            "dhcp",
            "load",
            "--interface",
            "eth0",
            "--identities",
            "2",
            "--allow-dhcp-load",
        ])
        .is_err()
    );
    assert!(
        parse(&[
            "dhcp",
            "load",
            "--interface",
            "eth0",
            "--identities",
            "17",
            "--allow-dhcp-load",
            "--dedicated-interface",
        ])
        .is_err()
    );
}

const SERVER_BASE: &[&str] = &[
    "dhcp",
    "server-assess",
    "--interface",
    "eth0",
    "--server-ip",
    "192.0.2.1",
    "--client-mac",
    "02:11:22:33:44:55",
    "--transaction",
    "305419896",
    "--offered-ip",
    "192.0.2.20",
    "--subnet-mask",
    "255.255.255.0",
    "--router",
    "192.0.2.1",
    "--dns-server",
    "192.0.2.53",
    "--domain",
    "assessment.invalid",
    "--allow-dhcp-server",
];

#[test]
fn parses_one_client_dhcp_server_assessment() -> Result<(), Box<dyn Error>> {
    let mut tokens = SERVER_BASE.to_vec();
    tokens.extend(["--final-response", "nak", "--dedicated-interface"]);
    let ActiveCommand::Dhcp {
        command: DhcpCommand::ServerAssess(args),
    } = parse(&tokens)?
    else {
        return Err("expected dhcp server-assess".into());
    };
    assert_eq!(args.server_ip.to_string(), "192.0.2.1");
    assert_eq!(args.offered_ip.to_string(), "192.0.2.20");
    assert_eq!(args.transaction, 0x1234_5678);
    assert_eq!(args.final_response, DhcpServerResponse::Nak);
    assert!(args.allow_dhcp_server);
    assert!(args.dedicated_interface);
    Ok(())
}

#[test]
fn dhcp_server_assessment_requires_both_acknowledgements() {
    assert!(parse(SERVER_BASE).is_err());
}

#[test]
fn parses_canary_assess_defaults_and_flags() -> Result<(), Box<dyn Error>> {
    let ActiveCommand::Canary {
        command: CanaryCommand::Assess(args),
    } = parse(&[
        "canary",
        "assess",
        "--source-interface",
        "veth0",
        "--receive-interface",
        "veth1",
    ])?
    else {
        return Err("expected canary assess".into());
    };
    assert_eq!(args.source_interface.name(), "veth0");
    assert_eq!(args.receive_interface.name(), "veth1");
    assert_eq!(args.expect, CanaryExpectation::Isolated);
    assert!(!args.unicast);
    assert_eq!(args.vlan, None);
    assert!(!args.allow_single_tag);
    assert_eq!(args.outer_vlan, None);
    assert_eq!(args.inner_vlan, None);

    let ActiveCommand::Canary {
        command: CanaryCommand::Assess(args),
    } = parse(&[
        "canary",
        "assess",
        "--source-interface",
        "veth0",
        "--receive-interface",
        "veth1",
        "--expect",
        "reachable",
        "--unicast",
    ])?
    else {
        return Err("expected canary assess".into());
    };
    assert_eq!(args.expect, CanaryExpectation::Reachable);
    assert!(args.unicast);
    Ok(())
}

#[test]
fn parses_explicit_double_tag_canary_assessment() -> Result<(), Box<dyn Error>> {
    let ActiveCommand::Canary {
        command: CanaryCommand::Assess(args),
    } = parse(&[
        "canary",
        "assess",
        "--source-interface",
        "eth0",
        "--receive-interface",
        "eth1",
        "--outer-vlan",
        "10",
        "--inner-vlan",
        "20",
        "--allow-double-tag",
        "--dedicated-interface",
    ])?
    else {
        return Err("expected canary assess".into());
    };
    assert_eq!(args.outer_vlan, Some(10));
    assert_eq!(args.inner_vlan, Some(20));
    assert!(args.allow_double_tag);
    assert!(args.dedicated_interface);
    Ok(())
}

#[test]
fn parses_explicit_single_tag_canary_assessment() -> Result<(), Box<dyn Error>> {
    let ActiveCommand::Canary {
        command: CanaryCommand::Assess(args),
    } = parse(&[
        "canary",
        "assess",
        "--source-interface",
        "eth0",
        "--receive-interface",
        "eth1",
        "--vlan",
        "37",
        "--allow-single-tag",
        "--dedicated-interface",
    ])?
    else {
        return Err("expected canary assess".into());
    };
    assert_eq!(args.vlan, Some(37));
    assert!(args.allow_single_tag);
    assert!(args.dedicated_interface);
    assert_eq!(args.outer_vlan, None);
    assert_eq!(args.inner_vlan, None);
    Ok(())
}
