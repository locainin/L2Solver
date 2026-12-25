use std::error::Error;

use clap::Parser;

use crate::{
    ActiveCommand, Cli, DiscoveryCommand, Dot1xCommand, DtpCommand, IslCommand, MplsCommand,
    StpCommand, VtpCommand,
};

fn parse(cmd: &str) -> Result<ActiveCommand, clap::Error> {
    let tokens = std::iter::once("l2solver-active").chain(cmd.split_whitespace());
    Cli::try_parse_from(tokens).map(|cli| cli.active.command)
}

#[test]
fn receive_only_observers_and_mpls_label_bounds() -> Result<(), Box<dyn Error>> {
    for protocol in ["vtp", "isl"] {
        assert!(parse(&format!("{protocol} observe")).is_err());
        for (suffix, expected_raw) in [("", false), (" --include-raw", true)] {
            let (ActiveCommand::Vtp {
                command: VtpCommand::Observe(options),
            }
            | ActiveCommand::Isl {
                command: IslCommand::Observe(options),
            }) = parse(&format!("{protocol} observe --interface test0{suffix}"))?
            else {
                return Err("expected receive-only observation".into());
            };
            assert_eq!(options.include_raw, expected_raw);
        }
    }
    assert!(matches!(
        parse("dtp observe --interface test0")?,
        ActiveCommand::Dtp {
            command: DtpCommand::Observe(_)
        }
    ));
    for (label, expected) in [("0", 0), ("1048575", 1_048_575)] {
        let ActiveCommand::Mpls {
            command: MplsCommand::Observe(options),
        } = parse(&format!(
            "mpls observe --interface test0 --expected-top-label {label}"
        ))?
        else {
            return Err("expected MPLS observation".into());
        };
        assert_eq!(
            (options.expected_top_label, options.observe.include_raw),
            (Some(expected), false)
        );
    }
    assert!(parse("mpls observe --interface test0 --expected-top-label 1048576").is_err());
    Ok(())
}

#[test]
fn switching_and_stp_active_arguments_require_scope_and_consent() -> Result<(), Box<dyn Error>> {
    let ActiveCommand::Vtp {
        command: VtpCommand::AddVlan(add),
    } = parse(
        "vtp add-vlan --interface test0 --domain LAB --revision 7 --snapshot /tmp/vtp-snapshot.json \
         --updater 192.0.2.10 --vlan-id 37 --vlan-name AUDIT --allow-vlan-advertisement --dedicated-interface",
    )?
    else {
        return Err("expected VTP add-VLAN".into());
    };
    assert_eq!(
        (
            add.transaction.domain.as_str(),
            add.transaction.revision,
            add.vlan_id,
            add.vlan_name.as_str(),
            add.transaction.version
        ),
        ("LAB", 7, 37, "AUDIT", 2)
    );

    let ActiveCommand::Vtp {
        command: VtpCommand::Acquire(acq),
    } = parse(
        "vtp acquire --interface test0 --peer-mac 02:00:00:00:00:02 --domain PRIVATE-DOMAIN \
         --allow-database-request --dedicated-interface",
    )?
    else {
        return Err("expected VTP acquire".into());
    };
    assert_eq!(
        (
            acq.peer_mac.bytes(),
            acq.domain.as_str(),
            acq.allow_database_request,
            acq.dedicated_interface
        ),
        ([2, 0, 0, 0, 0, 2], "PRIVATE-DOMAIN", true, true)
    );

    for cmd in [
        "vtp delete-vlan --interface test0 --domain LAB --revision 7 --snapshot /tmp/vtp-snapshot.json \
         --updater 192.0.2.10 --vlan-id 37 --allow-vlan-advertisement --dedicated-interface",
        "vtp delete-all-vlans --interface test0 --domain LAB --revision 7 --snapshot /tmp/vtp-snapshot.json \
         --updater 192.0.2.10 --allow-vlan-advertisement --dedicated-interface",
    ] {
        assert!(matches!(
            parse(cmd)?,
            ActiveCommand::Vtp {
                command: VtpCommand::DeleteVlan(_) | VtpCommand::DeleteAllVlans(_)
            }
        ));
    }

    let ActiveCommand::Dtp {
        command: DtpCommand::Negotiate(dtp),
    } = parse(
        "dtp negotiate --interface test0 --domain PRIVATE-DOMAIN --allow-trunk-negotiation --dedicated-interface",
    )?
    else {
        return Err("expected DTP negotiate".into());
    };
    assert_eq!(
        (dtp.domain.as_str(), dtp.interval_ms),
        ("PRIVATE-DOMAIN", 250)
    );

    assert!(matches!(
        parse("stp guard-assess --interface test0 --allow-superior-bpdu --dedicated-interface")?,
        ActiveCommand::Stp {
            command: StpCommand::GuardAssess(_)
        }
    ));
    assert!(matches!(
        parse("stp tcn-assess --interface test0 --allow-topology-change --dedicated-interface")?,
        ActiveCommand::Stp {
            command: StpCommand::TcnAssess(_)
        }
    ));
    Ok(())
}

fn check_mpls_probe_arguments() -> Result<(), Box<dyn Error>> {
    let ActiveCommand::Mpls {
        command: MplsCommand::Probe(udp),
    } = parse(
        "mpls probe --interface test0 --destination-mac 02:00:00:00:00:02 --label 100 200 \
         --destination-ip 192.0.2.20 --allow-mpls-probe --dedicated-interface",
    )?
    else {
        return Err("expected MPLS UDP probe".into());
    };
    assert_eq!(
        (
            udp.common.label.as_slice(),
            udp.source_port.get(),
            udp.destination_port.get()
        ),
        (&[100, 200][..], 49_152, 33_434)
    );

    let ActiveCommand::Mpls {
        command: MplsCommand::ProbeTcpSyn(tcp),
    } = parse(
        "mpls probe-tcp-syn --interface test0 --destination-mac 02:00:00:00:00:02 --label 100 \
         --destination-ip 192.0.2.20 --destination-port 8443 --sequence 1638 --allow-mpls-probe --dedicated-interface",
    )?
    else {
        return Err("expected MPLS TCP SYN probe".into());
    };
    assert_eq!(
        (
            tcp.common.label.as_slice(),
            tcp.destination_port.get(),
            tcp.sequence
        ),
        (&[100][..], 8443, 1638)
    );

    let ActiveCommand::Mpls {
        command: MplsCommand::ProbeIcmpEcho(icmp),
    } = parse(
        "mpls probe-icmp-echo --interface test0 --destination-mac 02:00:00:00:00:02 --label 100 200 \
         --destination-ip 192.0.2.20 --identifier 66 --sequence 67 --allow-mpls-probe --dedicated-interface",
    )?
    else {
        return Err("expected MPLS ICMP probe".into());
    };
    assert_eq!(
        (icmp.common.label.as_slice(), icmp.identifier, icmp.sequence),
        (&[100, 200][..], 66, 67)
    );
    Ok(())
}

#[test]
fn relay_mpls_and_cdp_active_arguments_preserve_typed_fields() -> Result<(), Box<dyn Error>> {
    let ActiveCommand::Dot1x {
        command: Dot1xCommand::Relay(relay),
    } = parse(
        "dot1x relay --authenticator-interface auth0 --supplicant-interface supp0 \
         --max-relay-frames 8 --allow-eap-relay --dedicated-interfaces --transparent-peer-identities",
    )?
    else {
        return Err("expected dot1x relay".into());
    };
    assert_eq!(
        (
            relay.authenticator_interface.name(),
            relay.supplicant_interface.name(),
            relay.max_relay_frames,
            relay.transparent_peer_identities
        ),
        ("auth0", "supp0", 8, true)
    );

    let ActiveCommand::Dot1x {
        command: Dot1xCommand::KeyRelay(key),
    } = parse(
        "dot1x key-relay --authenticator-interface auth0 --supplicant-interface supp0 \
         --authenticator-mac 02:00:00:00:00:01 --supplicant-mac 02:00:00:00:00:02 \
         --max-relay-frames 4 --allow-eapol-key-relay --dedicated-interfaces",
    )?
    else {
        return Err("expected EAPOL-Key relay".into());
    };
    assert_eq!(
        (
            key.authenticator_mac.bytes(),
            key.supplicant_mac.bytes(),
            key.max_relay_frames
        ),
        ([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2], 4)
    );

    check_mpls_probe_arguments()?;

    let ActiveCommand::Discovery {
        command: DiscoveryCommand::AdvertiseCdp(cdp),
    } = parse(
        "discovery advertise-cdp --interface test0 --device audit-switch --port Test0 \
         --allow-cdp-advertisement --dedicated-interface",
    )?
    else {
        return Err("expected CDP advertise".into());
    };
    assert_eq!(
        (cdp.device.as_str(), cdp.port.as_str()),
        ("audit-switch", "Test0")
    );

    let ActiveCommand::Discovery {
        command: DiscoveryCommand::LoadCdp(load),
    } = parse(
        "discovery load-cdp --interface test0 --device-prefix audit --port Test0 \
         --identity-count 4 --allow-neighbor-load --dedicated-interface",
    )?
    else {
        return Err("expected CDP load".into());
    };
    assert_eq!(
        (load.identity_count, load.device_prefix.as_str()),
        (4, "audit")
    );
    Ok(())
}

#[test]
fn observer_and_active_commands_reject_missing_consent_or_out_of_range_counts() {
    let invalid = [
        "vtp add-vlan --interface test0 --domain LAB --revision 7 --snapshot /tmp/vtp-snapshot.json \
         --updater 192.0.2.10 --vlan-id 37 --vlan-name AUDIT",
        "vtp acquire --interface test0 --peer-mac 02:00:00:00:00:02 --domain PRIVATE-DOMAIN",
        "dtp negotiate --interface test0",
        "stp guard-assess --interface test0",
        "stp tcn-assess --interface test0",
        "dot1x relay --authenticator-interface auth0 --supplicant-interface supp0",
        "dot1x key-relay --authenticator-interface auth0 --supplicant-interface supp0 \
         --authenticator-mac 02:00:00:00:00:01 --supplicant-mac 02:00:00:00:00:02",
        "discovery advertise-cdp --interface test0 --device audit-switch --port Test0",
        "discovery load-cdp --interface test0 --device-prefix audit --port Test0 \
         --identity-count 17 --allow-neighbor-load --dedicated-interface",
    ];
    for cmd in invalid {
        assert!(parse(cmd).is_err(), "expected parse rejection for: {cmd}");
    }
}
