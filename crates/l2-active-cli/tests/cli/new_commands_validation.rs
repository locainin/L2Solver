//! CLI parsing tests for extended active commands and consent guards

use std::error::Error;

use clap::Parser;
use l2_active_cli::{ActiveCommand, Cli};

fn parse(cmd: &str) -> Result<ActiveCommand, clap::Error> {
    let tokens = std::iter::once("l2solver-active").chain(cmd.split_whitespace());
    Cli::try_parse_from(tokens).map(|cli| cli.active.command)
}

#[test]
fn enforces_consent_bounds_and_paired_cli_flags() {
    let invalid = [
        "link assess-udld --interface eth0 --device LOCAL --port Gi0/1 --device-name S1 \
         --echo-device PEER --allow-udld-advertisement --dedicated-interface",
        "link assess-udld --interface eth0 --device LOCAL --port Gi0/1 --device-name S1 \
         --echo-port Gi0/2 --allow-udld-advertisement --dedicated-interface",
        "dhcp load --interface eth0 --identities 17 --allow-dhcp-load --dedicated-interface",
    ];
    for cmd in invalid {
        assert!(
            parse(cmd).is_err(),
            "expected CLI parse rejection for: {cmd}"
        );
    }
}

const DUAL_CONSENT_CASES: &[(&str, &str, &str)] = &[
    (
        "arp tagged-assess --interface eth0 --legitimate-owner-mac 02:00:00:00:00:03 \
         --target-mac 02:00:00:00:00:02 --claimed-ip 192.0.2.1 --target-ip 192.0.2.20 --vlan 37",
        "--allow-tagged-arp",
        "--dedicated-interface",
    ),
    (
        "ndp ra-guard-assess --interface eth0 --prefix 2001:db8:: --prefix-len 64",
        "--allow-ra-guard",
        "--dedicated-interface",
    ),
    (
        "ndp override-assess --interface eth0 --observer-mac 02:00:00:00:00:02 \
         --observer-ip 2001:db8::2 --prefix-len 64 --target-ip 2001:db8::3 \
         --legitimate-owner-mac 02:00:00:00:00:03",
        "--allow-neighbor-override",
        "--dedicated-interface",
    ),
    (
        "dhcp shield-v6-assess --interface eth0 --message advertise --transaction 010203 \
         --client-duid 00030001020000000002 --iaid 1 --server-ip fe80::1 \
         --server-duid 00030001020000000001 --client-mac 02:00:00:00:00:02 \
         --client-ip fe80::2 --offered-address 2001:db8::2",
        "--allow-dhcpv6-shield",
        "--dedicated-interface",
    ),
    (
        "dhcp release --interface eth0 --client-ip 192.0.2.10 --server-ip 192.0.2.1 \
         --server-mac 02:11:22:33:44:55",
        "--allow-lease-release",
        "--dedicated-interface",
    ),
    (
        "dhcp load --interface eth0 --identities 2",
        "--allow-dhcp-load",
        "--dedicated-interface",
    ),
    (
        "dhcp server-assess --interface eth0 --server-ip 192.0.2.1 --client-mac 02:11:22:33:44:55 \
         --transaction 1 --offered-ip 192.0.2.20 --subnet-mask 255.255.255.0 \
         --router 192.0.2.1 --dns-server 192.0.2.53 --domain assessment.invalid",
        "--allow-dhcp-server",
        "--dedicated-interface",
    ),
    (
        "stp load-assess --interface eth0 --identity-count 2",
        "--allow-control-plane-load",
        "--dedicated-interface",
    ),
    (
        "stp alternate-assess --interface eth0 --root-mac 02:00:00:00:00:02 \
         --root-path-cost 1 --port-number 1",
        "--allow-role-advertisement",
        "--dedicated-interface",
    ),
    (
        "stp mstp-assess --interface eth0 --external-root 02:00:00:00:00:02 \
         --regional-root 02:00:00:00:00:03 --region-name REG \
         --digest 5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a --port-number 1 --remaining-hops 1 --sends 1",
        "--allow-mstp-advertisement",
        "--dedicated-interface",
    ),
    (
        "stp pvst-assess --interface eth0 --root-mac 02:00:00:00:00:02 --vlan 10",
        "--allow-pvst-advertisement",
        "--dedicated-interface",
    ),
    (
        "discovery refresh-cdp --interface eth0 --device sw1 --port Gi0/1",
        "--allow-cdp-refresh",
        "--dedicated-interface",
    ),
    (
        "discovery assess-lldp-med --interface eth0 --port Gi0/1",
        "--allow-lldp-med-advertisement",
        "--dedicated-interface",
    ),
    (
        "discovery assess-dcbx --interface eth0 --port Gi0/1 --application 3:ethertype:0x8906",
        "--allow-dcbx-advertisement",
        "--dedicated-interface",
    ),
    (
        "link assess-lacp --interface eth0 --partner-system 02:00:00:00:00:02",
        "--allow-lacp-advertisement",
        "--dedicated-interface",
    ),
    (
        "link assess-pagp --interface eth0",
        "--allow-pagp-advertisement",
        "--dedicated-interface",
    ),
    (
        "link assess-udld --interface eth0 --device D1 --port P1 --device-name S1",
        "--allow-udld-advertisement",
        "--dedicated-interface",
    ),
    (
        "dot1x probe --interface eth0",
        "--allow-eapol-start",
        "--dedicated-interface",
    ),
    (
        "dot1x mka-posture --interface eth0",
        "--allow-eapol-start",
        "--dedicated-interface",
    ),
    (
        "isl assess --interface eth0 --destination-mac 02:00:00:00:00:02 --vlan 10 --port-index 1",
        "--allow-isl-canary",
        "--dedicated-interface",
    ),
    (
        "vxlan assess --interface eth0 --source-ip 192.0.2.10 --destination-mac 02:00:00:00:00:02 \
         --destination-ip 192.0.2.20 --vni 100 --inner-source-mac 02:00:00:00:01:01 \
         --inner-destination-mac 02:00:00:00:01:02",
        "--allow-vxlan",
        "--dedicated-interface",
    ),
    (
        "vlan provider-qinq --source-interface eth0 --receive-interface eth1 \
         --cell service:100:0:0/customer:10:0:0",
        "--allow-provider-qinq",
        "--dedicated-interfaces",
    ),
    (
        "hsrp advertise --interface eth0 --virtual-ip 192.0.2.1",
        "--allow-hsrp-advertisement",
        "--dedicated-interface",
    ),
    (
        "vrrp advertise --interface eth0 --vrid 10 --virtual-ip 192.0.2.1",
        "--allow-vrrp-advertisement",
        "--dedicated-interface",
    ),
    (
        "glbp advertise --interface eth0 --group 10 --virtual-ip 192.0.2.1",
        "--allow-glbp-advertisement",
        "--dedicated-interface",
    ),
    (
        "mpls probe --interface eth0 --destination-mac 02:00:00:00:00:02 --label 16 --destination-ip 192.0.2.20",
        "--allow-mpls-probe",
        "--dedicated-interface",
    ),
    (
        "mpls probe-tcp-syn --interface eth0 --destination-mac 02:00:00:00:00:02 --label 16 --destination-ip 192.0.2.20",
        "--allow-mpls-probe",
        "--dedicated-interface",
    ),
    (
        "mpls probe-icmp-echo --interface eth0 --destination-mac 02:00:00:00:00:02 --label 16 --destination-ip 192.0.2.20",
        "--allow-mpls-probe",
        "--dedicated-interface",
    ),
];

const INVALID_PROFILE_CASES: &[&str] = &[
    // QinQ tag and cell errors
    "vlan provider-qinq --source-interface eth0 --receive-interface eth1 \
     --cell service:100:0:0 --allow-provider-qinq --dedicated-interfaces",
    "vlan provider-qinq --source-interface eth0 --receive-interface eth1 \
     --cell service:100:0:0/customer:10:0:0/customer:20:0:0 --allow-provider-qinq --dedicated-interfaces",
    "vlan provider-qinq --source-interface eth0 --receive-interface eth1 \
     --cell bogus:100:0:0/customer:10:0:0 --allow-provider-qinq --dedicated-interfaces",
    "vlan provider-qinq --source-interface eth0 --receive-interface eth1 \
     --cell service:0:0:0/customer:10:0:0 --allow-provider-qinq --dedicated-interfaces",
    "vlan provider-qinq --source-interface eth0 --receive-interface eth1 \
     --cell service:4095:0:0/customer:10:0:0 --allow-provider-qinq --dedicated-interfaces",
    "vlan provider-qinq --source-interface eth0 --receive-interface eth1 \
     --cell service:100:8:0/customer:10:0:0 --allow-provider-qinq --dedicated-interfaces",
    "vlan provider-qinq --source-interface eth0 --receive-interface eth1 \
     --cell service:100:0:maybe/customer:10:0:0 --allow-provider-qinq --dedicated-interfaces",
    // VXLAN mobility source and bounds
    "vxlan assess --interface eth0 --source-ip 192.0.2.10 --mobility-source 02:00:00:00:00:03 \
     --destination-mac 02:00:00:00:00:02 --destination-ip 192.0.2.20 --vni 100 \
     --inner-source-mac 02:00:00:00:01:01 --inner-destination-mac 02:00:00:00:01:02 \
     --allow-vxlan --dedicated-interface",
    "vxlan assess --interface eth0 --source-ip 192.0.2.10 \
     --mobility-source 02:00:00:00:00:03@192.0.2.11@extra \
     --destination-mac 02:00:00:00:00:02 --destination-ip 192.0.2.20 --vni 100 \
     --inner-source-mac 02:00:00:00:01:01 --inner-destination-mac 02:00:00:00:01:02 \
     --allow-vxlan --dedicated-interface",
    "vxlan assess --interface eth0 --source-ip 192.0.2.10 --destination-mac 02:00:00:00:00:02 \
     --destination-ip 192.0.2.20 --vni 0 --inner-source-mac 02:00:00:00:01:01 \
     --inner-destination-mac 02:00:00:00:01:02 --allow-vxlan --dedicated-interface",
    "vxlan assess --interface eth0 --source-ip 192.0.2.10 --destination-mac 02:00:00:00:00:02 \
     --destination-ip 192.0.2.20 --vni 16777216 --inner-source-mac 02:00:00:00:01:01 \
     --inner-destination-mac 02:00:00:00:01:02 --allow-vxlan --dedicated-interface",
    "vxlan assess --interface eth0 --source-ip 192.0.2.10 --destination-mac 02:00:00:00:00:02 \
     --destination-ip 192.0.2.20 --vni 100 --inner-source-mac 02:00:00:00:01:01 \
     --inner-destination-mac 02:00:00:00:01:02 --interval-ms 9 --allow-vxlan --dedicated-interface",
    // DCBX parsers and bounds
    "discovery assess-dcbx --interface eth0 --port Gi0/1 --priority-to-class 0,1,2 \
     --application 3:ethertype:0x8906 --allow-dcbx-advertisement --dedicated-interface",
    "discovery assess-dcbx --interface eth0 --port Gi0/1 \
     --algorithms strict,bogus,strict,strict,strict,strict,strict,strict \
     --application 3:ethertype:0x8906 --allow-dcbx-advertisement --dedicated-interface",
    "discovery assess-dcbx --interface eth0 --port Gi0/1 \
     --application 3:bogus:80 --allow-dcbx-advertisement --dedicated-interface",
    "discovery assess-dcbx --interface eth0 --port Gi0/1 \
     --application 3:tcp:80:extra --allow-dcbx-advertisement --dedicated-interface",
    "discovery assess-dcbx --interface eth0 --port Gi0/1 \
     --application 3:tcp:+80 --allow-dcbx-advertisement --dedicated-interface",
    "discovery assess-dcbx --interface eth0 --port Gi0/1 --max-traffic-classes 9 \
     --application 3:ethertype:0x8906 --allow-dcbx-advertisement --dedicated-interface",
    // LLDP-MED, PAgP, UDLD, GLBP, HSRP, VRRP, MPLS, Canary conflicts
    "discovery assess-lldp-med --interface eth0 --port Gi0/1 --application video \
     --allow-lldp-med-advertisement --dedicated-interface",
    "discovery assess-lldp-med --interface eth0 --port Gi0/1 --dscp 64 \
     --allow-lldp-med-advertisement --dedicated-interface",
    "link assess-pagp --interface eth0 --local-learn invalid \
     --allow-pagp-advertisement --dedicated-interface",
    "link assess-udld --interface eth0 --device D1 --port P1 --device-name S1 \
     --opcode flush --allow-udld-advertisement --dedicated-interface",
    "glbp observe --interface eth0 --group 1024",
    "glbp advertise --interface eth0 --group 10 --virtual-ip 192.0.2.1 --priority 0 \
     --allow-glbp-advertisement --dedicated-interface",
    "glbp advertise --interface eth0 --group 10 --virtual-ip 192.0.2.1 --sends 1 \
     --allow-glbp-advertisement --dedicated-interface",
    "hsrp advertise --interface eth0 --virtual-ip 192.0.2.1 --hold-seconds 1 \
     --allow-hsrp-advertisement --dedicated-interface",
    "vrrp advertise --interface eth0 --vrid 0 --virtual-ip 192.0.2.1 \
     --allow-vrrp-advertisement --dedicated-interface",
    "vrrp advertise --interface eth0 --vrid 10 --virtual-ip 192.0.2.1 --advertisement-interval-cs 0 \
     --allow-vrrp-advertisement --dedicated-interface",
    "vrrp advertise --interface eth0 --vrid 10 --virtual-ip 192.0.2.1 --advertisement-interval-cs 4096 \
     --allow-vrrp-advertisement --dedicated-interface",
    "vrrp advertise --interface eth0 --vrid 10 --virtual-ip 192.0.2.1 --interval-ms 9 \
     --allow-vrrp-advertisement --dedicated-interface",
    "mpls probe --interface eth0 --destination-mac 02:00:00:00:00:02 --label 15 \
     --destination-ip 192.0.2.20 --allow-mpls-probe --dedicated-interface",
    "mpls probe --interface eth0 --destination-mac 02:00:00:00:00:02 --label 16 17 18 \
     --destination-ip 192.0.2.20 --allow-mpls-probe --dedicated-interface",
    "canary assess --source-interface eth0 --receive-interface eth1 --vlan 10 --outer-vlan 20",
    "canary assess --source-interface eth0 --receive-interface eth1 --allow-single-tag",
    "canary assess --source-interface eth0 --receive-interface eth1 --vlan 10 --allow-double-tag",
];

#[test]
fn missing_consent_flags() {
    for &(base, consent, dedicated) in DUAL_CONSENT_CASES {
        assert!(
            parse(&format!("{base} {consent}")).is_err(),
            "accepted without {dedicated}: {base}"
        );
        assert!(
            parse(&format!("{base} {dedicated}")).is_err(),
            "accepted without {consent}: {base}"
        );
        assert!(
            parse(&format!("{base} {consent} {dedicated}")).is_ok(),
            "rejected valid dual-consent command: {base}"
        );
    }
}

#[test]
fn malformed_hex_mac_rejected() {
    // 32-byte UTF-8 string whose multi-byte characters cross even byte offsets must reject cleanly without panicking
    let utf8_32_bytes = format!("a{}a", "€".repeat(10));
    assert_eq!(utf8_32_bytes.len(), 32);
    let plus_digest = "+a".repeat(16);
    for digest in [
        utf8_32_bytes.as_str(),
        plus_digest.as_str(),
        "5a5a",
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
    ] {
        let args = [
            "l2solver-active",
            "stp",
            "mstp-assess",
            "--interface",
            "eth0",
            "--external-root",
            "02:00:00:00:00:02",
            "--regional-root",
            "02:00:00:00:00:03",
            "--region-name",
            "REG",
            "--digest",
            digest,
            "--port-number",
            "1",
            "--remaining-hops",
            "1",
            "--sends",
            "1",
            "--allow-mstp-advertisement",
            "--dedicated-interface",
        ];
        assert!(
            Cli::try_parse_from(args).is_err(),
            "accepted invalid digest: {digest:?}"
        );
    }

    for mac in [
        "+2:+0:+0:+0:+0:+1",
        "2:00:00:00:00:01",
        "02:00:00:00:00:01:02",
        "02:00:00:00:00:gg",
    ] {
        let args = [
            "l2solver-active",
            "arp",
            "probe",
            "--interface",
            "eth0",
            "--target",
            "192.0.2.10",
            "--expected-mac",
            mac,
        ];
        assert!(
            Cli::try_parse_from(args).is_err(),
            "accepted invalid MAC: {mac:?}"
        );
    }
}

#[test]
fn pppoe_duid_bounds() {
    let long_service = "a".repeat(l2_active::pppoe::MAX_SERVICE_NAME_LEN);
    let over_service = "a".repeat(l2_active::pppoe::MAX_SERVICE_NAME_LEN + 1);
    for (service, expect_ok) in [(&long_service, true), (&over_service, false)] {
        let args = [
            "l2solver-active",
            "pppoe",
            "discover",
            "--interface",
            "eth0",
            "--service-name",
            service.as_str(),
        ];
        assert_eq!(Cli::try_parse_from(args).is_ok(), expect_ok);
    }

    let max_duid = "aa".repeat(128);
    let over_duid = "aa".repeat(129);
    for (flag, value, expect_ok) in [
        ("--client-duid", "01", true),
        ("--client-duid", max_duid.as_str(), true),
        ("--client-duid", "", false),
        ("--client-duid", "123", false),
        ("--client-duid", over_duid.as_str(), false),
        ("--client-duid", "+a", false),
        ("--transaction", "01020", false),
        ("--transaction", "01020g", false),
    ] {
        let mut args = vec![
            "l2solver-active",
            "dhcp",
            "shield-v6-assess",
            "--interface",
            "eth0",
            "--message",
            "reply",
            "--iaid",
            "1",
            "--server-ip",
            "fe80::1",
            "--server-duid",
            "0003",
            "--client-mac",
            "02:00:00:00:00:02",
            "--client-ip",
            "fe80::2",
            "--offered-address",
            "2001:db8::2",
            "--allow-dhcpv6-shield",
            "--dedicated-interface",
        ];
        if flag != "--transaction" {
            args.extend(["--transaction", "010203"]);
        }
        if flag != "--client-duid" {
            args.extend(["--client-duid", "0003"]);
        }
        args.extend([flag, value]);
        assert_eq!(
            Cli::try_parse_from(args).is_ok(),
            expect_ok,
            "{flag}={value}"
        );
    }
}

#[test]
fn protocol_profile_parsers() {
    for cmd in [
        "vlan provider-qinq --source-interface eth0 --receive-interface eth1 \
         --cell 0x88a8:1:7:true/0x8100:4094:0:false --cell 88a8:100:2:1/8100:200:3:0 \
         --expect outer-popped --allow-provider-qinq --dedicated-interfaces",
        "dtp negotiate --interface eth0 --domain '' --allow-trunk-negotiation --dedicated-interface",
    ] {
        let tokens = std::iter::once("l2solver-active").chain(
            cmd.split_whitespace()
                .map(|token| if token == "''" { "" } else { token }),
        );
        assert!(Cli::try_parse_from(tokens).is_ok(), "rejected valid: {cmd}");
    }
    for &cmd in INVALID_PROFILE_CASES {
        assert!(parse(cmd).is_err(), "accepted invalid: {cmd}");
    }
}

#[test]
fn invalid_protocol_text() -> Result<(), Box<dyn Error>> {
    let over_32 = "a".repeat(33);
    let over_61 = "a".repeat(62);
    let over_64 = "a".repeat(65);
    let cases = [
        (
            format!(
                "dtp negotiate --interface eth0 --domain {over_32} --allow-trunk-negotiation --dedicated-interface"
            ),
            "DTP domain",
        ),
        (
            format!(
                "discovery load-cdp --interface eth0 --device-prefix {over_61} --port Gi0/1 --identity-count 2 --allow-neighbor-load --dedicated-interface"
            ),
            "CDP Device ID prefix",
        ),
        (
            format!(
                "discovery advertise-cdp --interface eth0 --device {over_64} --port Gi0/1 --allow-cdp-advertisement --dedicated-interface"
            ),
            "CDP identity",
        ),
        (
            format!(
                "discovery assess-lldp-med --interface eth0 --port {over_64} --allow-lldp-med-advertisement --dedicated-interface"
            ),
            "LLDP Port ID",
        ),
        (
            format!(
                "discovery assess-dcbx --interface eth0 --port {over_64} --application 3:ethertype:0x8906 --allow-dcbx-advertisement --dedicated-interface"
            ),
            "LLDP Port ID",
        ),
        (
            format!(
                "link assess-udld --interface eth0 --device {over_64} --port Gi0/1 --device-name S1 --allow-udld-advertisement --dedicated-interface"
            ),
            "UDLD identity",
        ),
    ];
    for (cmd, expected_text) in cases {
        let Err(err) = parse(&cmd) else {
            return Err(format!("accepted invalid {expected_text}").into());
        };
        let text = err.to_string();
        assert!(
            text.contains(expected_text),
            "expected {expected_text:?} in error: {text}"
        );
    }
    Ok(())
}

#[test]
fn rejects_control_and_empty_protocol_domains() {
    for (args, label) in [
        (
            &[
                "l2solver-active",
                "dtp",
                "negotiate",
                "--interface",
                "eth0",
                "--domain",
                "bad\x1fname",
                "--allow-trunk-negotiation",
                "--dedicated-interface",
            ][..],
            "dtp domain control char",
        ),
        (
            &[
                "l2solver-active",
                "vtp",
                "acquire",
                "--interface",
                "eth0",
                "--peer-mac",
                "02:00:00:00:00:02",
                "--domain",
                "",
                "--allow-database-request",
                "--dedicated-interface",
            ][..],
            "empty vtp domain",
        ),
    ] {
        assert!(
            Cli::try_parse_from(args).is_err(),
            "accepted invalid {label}"
        );
    }
}
