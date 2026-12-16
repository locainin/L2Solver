use std::error::Error;

use clap::Parser;

use crate::{
    ActiveCommand, Cli, DiscoveryCommand, Dot1xCommand, DtpCommand, MplsCommand, ObserveCommand,
    StpCommand, VtpCommand,
};

#[test]
fn receive_only_observers_require_an_interface_and_explicit_raw_opt_in()
-> Result<(), Box<dyn Error>> {
    for protocol in ["vtp", "isl"] {
        assert!(Cli::try_parse_from(["l2solver-active", protocol, "observe"]).is_err());
        let cli = Cli::try_parse_from([
            "l2solver-active",
            protocol,
            "observe",
            "--interface",
            "test0",
        ])?;
        let (ActiveCommand::Vtp {
            command: VtpCommand::Observe(options),
        }
        | ActiveCommand::Isl {
            command: ObserveCommand::Observe(options),
        }) = cli.active.command
        else {
            return Err("expected receive-only observation".into());
        };
        assert!(!options.include_raw);
        let cli = Cli::try_parse_from([
            "l2solver-active",
            protocol,
            "observe",
            "--interface",
            "test0",
            "--include-raw",
        ])?;
        let (ActiveCommand::Vtp {
            command: VtpCommand::Observe(options),
        }
        | ActiveCommand::Isl {
            command: ObserveCommand::Observe(options),
        }) = cli.active.command
        else {
            return Err("expected receive-only observation".into());
        };
        assert!(options.include_raw);
    }
    let cli = Cli::try_parse_from(["l2solver-active", "dtp", "observe", "--interface", "test0"])?;
    assert!(matches!(
        cli.active.command,
        ActiveCommand::Dtp {
            command: DtpCommand::Observe(_)
        }
    ));
    Ok(())
}

#[test]
fn vtp_add_vlan_requires_typed_fields_and_acknowledgements() -> Result<(), Box<dyn Error>> {
    assert!(
        Cli::try_parse_from([
            "l2solver-active",
            "vtp",
            "add-vlan",
            "--interface",
            "test0",
            "--domain",
            "LAB",
            "--revision",
            "7",
            "--snapshot",
            "/tmp/vtp-snapshot.json",
            "--updater",
            "192.0.2.10",
            "--vlan-id",
            "37",
            "--vlan-name",
            "AUDIT",
        ])
        .is_err()
    );
    let cli = Cli::try_parse_from([
        "l2solver-active",
        "vtp",
        "add-vlan",
        "--interface",
        "test0",
        "--domain",
        "LAB",
        "--revision",
        "7",
        "--snapshot",
        "/tmp/vtp-snapshot.json",
        "--updater",
        "192.0.2.10",
        "--vlan-id",
        "37",
        "--vlan-name",
        "AUDIT",
        "--allow-vlan-advertisement",
        "--dedicated-interface",
    ])?;
    let ActiveCommand::Vtp {
        command: VtpCommand::AddVlan(options),
    } = cli.active.command
    else {
        return Err("expected VTP add-VLAN assessment".into());
    };
    assert_eq!(options.domain, "LAB");
    assert_eq!(options.revision, 7);
    assert_eq!(options.vlan_id, 37);
    assert_eq!(options.vlan_name, "AUDIT");
    assert_eq!(options.version, 2);
    Ok(())
}

#[test]
fn vtp_delete_variants_require_complete_transaction_scope() -> Result<(), Box<dyn Error>> {
    for command in ["delete-vlan", "delete-all-vlans"] {
        let mut args = vec![
            "l2solver-active",
            "vtp",
            command,
            "--interface",
            "test0",
            "--domain",
            "LAB",
            "--revision",
            "7",
            "--snapshot",
            "/tmp/vtp-snapshot.json",
            "--updater",
            "192.0.2.10",
            "--allow-vlan-advertisement",
            "--dedicated-interface",
        ];
        if command == "delete-vlan" {
            args.extend(["--vlan-id", "37"]);
        }
        let cli = Cli::try_parse_from(args)?;
        assert!(matches!(
            cli.active.command,
            ActiveCommand::Vtp {
                command: VtpCommand::DeleteVlan(_) | VtpCommand::DeleteAllVlans(_)
            }
        ));
    }
    Ok(())
}

#[test]
fn dtp_negotiation_requires_explicit_acknowledgements() -> Result<(), Box<dyn Error>> {
    assert!(
        Cli::try_parse_from([
            "l2solver-active",
            "dtp",
            "negotiate",
            "--interface",
            "test0",
        ])
        .is_err()
    );
    let cli = Cli::try_parse_from([
        "l2solver-active",
        "dtp",
        "negotiate",
        "--interface",
        "test0",
        "--domain",
        "PRIVATE-DOMAIN",
        "--allow-trunk-negotiation",
        "--dedicated-interface",
    ])?;
    let ActiveCommand::Dtp {
        command: DtpCommand::Negotiate(options),
    } = cli.active.command
    else {
        return Err("expected DTP negotiation".into());
    };
    assert_eq!(options.domain, "PRIVATE-DOMAIN");
    assert_eq!(options.interval_ms, 250);
    Ok(())
}

#[test]
fn stp_guard_assessment_requires_explicit_acknowledgements() -> Result<(), Box<dyn Error>> {
    assert!(
        Cli::try_parse_from([
            "l2solver-active",
            "stp",
            "guard-assess",
            "--interface",
            "test0",
        ])
        .is_err()
    );
    let cli = Cli::try_parse_from([
        "l2solver-active",
        "stp",
        "guard-assess",
        "--interface",
        "test0",
        "--allow-superior-bpdu",
        "--dedicated-interface",
    ])?;
    assert!(matches!(
        cli.active.command,
        ActiveCommand::Stp {
            command: StpCommand::GuardAssess(_)
        }
    ));
    Ok(())
}

#[test]
fn dot1x_relay_requires_two_interfaces_and_explicit_acknowledgements() -> Result<(), Box<dyn Error>>
{
    assert!(
        Cli::try_parse_from([
            "l2solver-active",
            "dot1x",
            "relay",
            "--authenticator-interface",
            "auth0",
            "--supplicant-interface",
            "supp0",
        ])
        .is_err()
    );
    let cli = Cli::try_parse_from([
        "l2solver-active",
        "dot1x",
        "relay",
        "--authenticator-interface",
        "auth0",
        "--supplicant-interface",
        "supp0",
        "--max-relay-frames",
        "8",
        "--allow-eap-relay",
        "--dedicated-interfaces",
        "--transparent-peer-identities",
    ])?;
    let ActiveCommand::Dot1x {
        command: Dot1xCommand::Relay(options),
    } = cli.active.command
    else {
        return Err("expected dot1x relay".into());
    };
    assert_eq!(options.authenticator_interface.name(), "auth0");
    assert_eq!(options.supplicant_interface.name(), "supp0");
    assert_eq!(options.max_relay_frames, 8);
    assert!(options.transparent_peer_identities);
    Ok(())
}

#[test]
fn stp_tcn_assessment_requires_explicit_acknowledgements() -> Result<(), Box<dyn Error>> {
    assert!(
        Cli::try_parse_from([
            "l2solver-active",
            "stp",
            "tcn-assess",
            "--interface",
            "test0",
        ])
        .is_err()
    );
    let cli = Cli::try_parse_from([
        "l2solver-active",
        "stp",
        "tcn-assess",
        "--interface",
        "test0",
        "--allow-topology-change",
        "--dedicated-interface",
    ])?;
    assert!(matches!(
        cli.active.command,
        ActiveCommand::Stp {
            command: StpCommand::TcnAssess(_)
        }
    ));
    Ok(())
}

#[test]
fn mpls_probe_requires_typed_stack_and_acknowledgements() -> Result<(), Box<dyn Error>> {
    let cli = Cli::try_parse_from([
        "l2solver-active",
        "mpls",
        "probe",
        "--interface",
        "test0",
        "--destination-mac",
        "02:00:00:00:00:02",
        "--label",
        "100",
        "200",
        "--destination-ip",
        "192.0.2.20",
        "--allow-mpls-probe",
        "--dedicated-interface",
    ])?;
    let ActiveCommand::Mpls {
        command: MplsCommand::Probe(options),
    } = cli.active.command
    else {
        return Err("expected MPLS probe".into());
    };
    assert_eq!(options.label, [100, 200]);
    assert_eq!(options.source_port.get(), 49_152);
    assert_eq!(options.destination_port.get(), 33_434);
    Ok(())
}

#[test]
fn mpls_tcp_and_icmp_probes_parse_typed_transport_fields() -> Result<(), Box<dyn Error>> {
    let tcp = Cli::try_parse_from([
        "l2solver-active",
        "mpls",
        "probe-tcp-syn",
        "--interface",
        "test0",
        "--destination-mac",
        "02:00:00:00:00:02",
        "--label",
        "100",
        "--destination-ip",
        "192.0.2.20",
        "--destination-port",
        "8443",
        "--sequence",
        "1638",
        "--allow-mpls-probe",
        "--dedicated-interface",
    ])?;
    let ActiveCommand::Mpls {
        command: MplsCommand::ProbeTcpSyn(options),
    } = tcp.active.command
    else {
        return Err("expected MPLS TCP SYN probe".into());
    };
    assert_eq!(options.label, [100]);
    assert_eq!(options.destination_port.get(), 8443);
    assert_eq!(options.sequence, 1638);

    let icmp = Cli::try_parse_from([
        "l2solver-active",
        "mpls",
        "probe-icmp-echo",
        "--interface",
        "test0",
        "--destination-mac",
        "02:00:00:00:00:02",
        "--label",
        "100",
        "200",
        "--destination-ip",
        "192.0.2.20",
        "--identifier",
        "66",
        "--sequence",
        "67",
        "--allow-mpls-probe",
        "--dedicated-interface",
    ])?;
    let ActiveCommand::Mpls {
        command: MplsCommand::ProbeIcmpEcho(options),
    } = icmp.active.command
    else {
        return Err("expected MPLS ICMP Echo probe".into());
    };
    assert_eq!(options.label, [100, 200]);
    assert_eq!(options.identifier, 66);
    assert_eq!(options.sequence, 67);
    Ok(())
}

#[test]
fn cdp_advertisement_requires_identity_and_explicit_acknowledgements() -> Result<(), Box<dyn Error>>
{
    assert!(
        Cli::try_parse_from([
            "l2solver-active",
            "discovery",
            "advertise-cdp",
            "--interface",
            "test0",
            "--device",
            "audit-switch",
            "--port",
            "Test0",
        ])
        .is_err()
    );
    let cli = Cli::try_parse_from([
        "l2solver-active",
        "discovery",
        "advertise-cdp",
        "--interface",
        "test0",
        "--device",
        "audit-switch",
        "--port",
        "Test0",
        "--allow-cdp-advertisement",
        "--dedicated-interface",
    ])?;
    let ActiveCommand::Discovery {
        command: DiscoveryCommand::AdvertiseCdp(options),
    } = cli.active.command
    else {
        return Err("expected CDP advertisement".into());
    };
    assert_eq!(options.device, "audit-switch");
    assert_eq!(options.port, "Test0");
    Ok(())
}

#[test]
fn cdp_load_requires_a_bounded_count_and_explicit_acknowledgements() -> Result<(), Box<dyn Error>> {
    assert!(
        Cli::try_parse_from([
            "l2solver-active",
            "discovery",
            "load-cdp",
            "--interface",
            "test0",
            "--device-prefix",
            "audit",
            "--port",
            "Test0",
            "--identity-count",
            "17",
            "--allow-neighbor-load",
            "--dedicated-interface",
        ])
        .is_err()
    );
    let cli = Cli::try_parse_from([
        "l2solver-active",
        "discovery",
        "load-cdp",
        "--interface",
        "test0",
        "--device-prefix",
        "audit",
        "--port",
        "Test0",
        "--identity-count",
        "4",
        "--allow-neighbor-load",
        "--dedicated-interface",
    ])?;
    let ActiveCommand::Discovery {
        command: DiscoveryCommand::LoadCdp(options),
    } = cli.active.command
    else {
        return Err("expected CDP load assessment".into());
    };
    assert_eq!(options.identity_count, 4);
    assert_eq!(options.device_prefix, "audit");
    Ok(())
}

#[test]
fn mpls_selected_top_label_is_limited_to_twenty_bits() -> Result<(), Box<dyn Error>> {
    for (label, expected) in [("0", 0), ("1048575", 1_048_575)] {
        let cli = Cli::try_parse_from([
            "l2solver-active",
            "mpls",
            "observe",
            "--interface",
            "test0",
            "--expected-top-label",
            label,
        ])?;
        let ActiveCommand::Mpls {
            command: MplsCommand::Observe(options),
        } = cli.active.command
        else {
            return Err("expected MPLS observation".into());
        };
        assert_eq!(options.expected_top_label, Some(expected));
        assert!(!options.observe.include_raw);
    }
    assert!(
        Cli::try_parse_from([
            "l2solver-active",
            "mpls",
            "observe",
            "--interface",
            "test0",
            "--expected-top-label",
            "1048576",
        ])
        .is_err()
    );
    Ok(())
}
