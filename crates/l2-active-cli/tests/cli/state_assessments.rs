use std::error::Error;

const FIXTURE: &str = "../l2-active/tests/state_assessments/fixtures/veth.py";

fn run_case(
    mode: &str,
    test: &str,
    marker: &str,
    args: &[&str],
    operation: &str,
    status: &str,
    sends: u64,
) -> Result<(), Box<dyn Error>> {
    if crate::namespace::child_mode(mode)? {
        let interface = std::env::var("L2_TEST_STATE_INTERFACE")?;
        let mut full = args.to_vec();
        full.extend(["--interface", interface.as_str()]);
        let (report, _) = crate::namespace::run_cli_json(&full, "600")?;
        assert_eq!(crate::json_str(&report, "/operation")?, operation);
        assert_eq!(crate::json_str(&report, "/status")?, status);
        assert_eq!(crate::json_str(&report, "/completion")?, "complete");
        assert_eq!(crate::json_u64(&report, "/tx/accepted_packets")?, sends);
        assert!(!crate::json_bool(&report, "/tx/delivery_confirmed")?);
        assert!(crate::json_bool(&report, "/cleanup/confirmed")?);
        return Ok(());
    }
    crate::namespace::run_veth_fixture(
        FIXTURE,
        mode,
        test,
        &[],
        &[marker, "cleanup_confirmed=true"],
    )?;
    Ok(())
}

#[test]
fn ra_guard_cli_sends_standard_extension_and_withdrawal() -> Result<(), Box<dyn Error>> {
    run_case(
        "ra-guard",
        "state_assessments::ra_guard_cli_sends_standard_extension_and_withdrawal",
        "ra_frames_captured=3",
        &[
            "ndp",
            "ra-guard-assess",
            "--source-ip",
            "fe80::10",
            "--prefix",
            "2001:db8:100::",
            "--prefix-len",
            "64",
            "--router-lifetime-seconds",
            "30",
            "--valid-lifetime-seconds",
            "60",
            "--preferred-lifetime-seconds",
            "30",
            "--allow-ra-guard",
            "--dedicated-interface",
        ],
        "ra_guard_assess",
        "sequence_transmitted",
        3,
    )
}

#[test]
fn tagged_arp_cli_sends_claim_and_exact_restoration() -> Result<(), Box<dyn Error>> {
    run_case(
        "tagged-arp",
        "state_assessments::tagged_arp_cli_sends_claim_and_exact_restoration",
        "tagged_arp_frames_captured=2",
        &[
            "arp",
            "tagged-assess",
            "--legitimate-owner-mac",
            "02:00:00:00:00:03",
            "--target-mac",
            "02:00:00:00:00:02",
            "--claimed-ip",
            "192.0.2.1",
            "--target-ip",
            "192.0.2.20",
            "--vlan",
            "37",
            "--allow-tagged-arp",
            "--dedicated-interface",
        ],
        "tagged_arp_assess",
        "sequence_transmitted",
        2,
    )
}

#[test]
fn dhcpv6_shield_cli_sends_one_correlated_server_response() -> Result<(), Box<dyn Error>> {
    run_case(
        "dhcpv6-shield",
        "state_assessments::dhcpv6_shield_cli_sends_one_correlated_server_response",
        "dhcpv6_shield_frames_captured=1",
        &[
            "dhcp",
            "shield-v6-assess",
            "--message",
            "advertise",
            "--transaction",
            "010203",
            "--client-duid",
            "00030001020000000002",
            "--iaid",
            "270544960",
            "--server-ip",
            "fe80::10",
            "--server-duid",
            "00030001020000000001",
            "--client-mac",
            "02:00:00:00:00:02",
            "--client-ip",
            "fe80::20",
            "--offered-address",
            "2001:db8::20",
            "--preferred-lifetime-seconds",
            "60",
            "--valid-lifetime-seconds",
            "120",
            "--allow-dhcpv6-shield",
            "--dedicated-interface",
        ],
        "dhcpv6_shield_assess",
        "response_transmitted",
        1,
    )
}

#[test]
fn neighbor_override_cli_sends_claim_and_restoration() -> Result<(), Box<dyn Error>> {
    run_case(
        "neighbor-override",
        "state_assessments::neighbor_override_cli_sends_claim_and_restoration",
        "neighbor_override_frames_captured=2",
        &[
            "ndp",
            "override-assess",
            "--observer-mac",
            "02:00:00:00:00:02",
            "--observer-ip",
            "2001:db8::20",
            "--prefix-len",
            "64",
            "--target-ip",
            "2001:db8::30",
            "--legitimate-owner-mac",
            "02:00:00:00:00:03",
            "--allow-neighbor-override",
            "--dedicated-interface",
        ],
        "neighbor_override_assess",
        "sequence_transmitted",
        2,
    )
}

#[test]
fn isl_canary_cli_sends_authenticated_envelope_and_collects_peer_frame()
-> Result<(), Box<dyn Error>> {
    run_case(
        "isl-canary",
        "state_assessments::isl_canary_cli_sends_authenticated_envelope_and_collects_peer_frame",
        "isl_canary_frames_captured=1",
        &[
            "isl",
            "assess",
            "--destination-mac",
            "02:00:00:00:00:02",
            "--vlan",
            "37",
            "--priority",
            "2",
            "--port-index",
            "9",
            "--allow-isl-canary",
            "--dedicated-interface",
        ],
        "isl_canary_assess",
        "observed",
        1,
    )
}

#[test]
fn provider_qinq_cli_executes_every_authenticated_matrix_cell() -> Result<(), Box<dyn Error>> {
    if crate::namespace::child_mode("provider-qinq")? {
        let source = std::env::var("L2_TEST_STATE_INTERFACE")?;
        let receiver = std::env::var("L2_TEST_STATE_RECEIVE_INTERFACE")?;
        let (report, _) = crate::namespace::run_cli_json(
            &[
                "vlan",
                "provider-qinq",
                "--source-interface",
                &source,
                "--receive-interface",
                &receiver,
                "--cell",
                "service:100:5:1/customer:37:3:0",
                "--cell",
                "customer:200:1:0/service:38:2:1",
                "--expect",
                "intact",
                "--allow-provider-qinq",
                "--dedicated-interfaces",
            ],
            "1200",
        )?;
        assert_eq!(
            crate::json_str(&report, "/operation")?,
            "provider_qinq_matrix"
        );
        assert_eq!(crate::json_str(&report, "/status")?, "matched_expected");
        assert_eq!(crate::json_str(&report, "/completion")?, "complete");
        assert_eq!(crate::json_u64(&report, "/cells_completed")?, 2);
        assert_eq!(crate::json_u64(&report, "/cells_expected")?, 2);
        let cells = crate::json_array(&report, "/cells")?;
        assert_eq!(cells.len(), 2);
        for cell in cells {
            assert_eq!(crate::json_str(cell, "/transformation")?, "intact");
            assert!(crate::json_bool(cell, "/authenticated")?);
            assert_eq!(crate::json_u64(cell, "/tx/accepted_packets")?, 1);
            assert!(!crate::json_bool(cell, "/tx/delivery_confirmed")?);
            assert!(crate::json_bool(cell, "/cleanup/confirmed")?);
        }
        return Ok(());
    }
    crate::namespace::run_veth_fixture(
        FIXTURE,
        "provider-qinq",
        "state_assessments::provider_qinq_cli_executes_every_authenticated_matrix_cell",
        &[],
        &["provider_qinq_frames_captured=2", "cleanup_confirmed=true"],
    )?;
    Ok(())
}

#[test]
fn vxlan_cli_executes_authenticated_two_vtep_mobility_sequence() -> Result<(), Box<dyn Error>> {
    run_case(
        "vxlan-mobility",
        "state_assessments::vxlan_cli_executes_authenticated_two_vtep_mobility_sequence",
        "vxlan_frames_captured=2",
        &[
            "vxlan",
            "assess",
            "--source-ip",
            "192.0.2.10",
            "--mobility-source",
            "02:00:00:00:00:03@192.0.2.11",
            "--destination-mac",
            "02:00:00:00:00:02",
            "--destination-ip",
            "192.0.2.20",
            "--vni",
            "7000",
            "--inner-source-mac",
            "02:00:00:00:01:01",
            "--inner-destination-mac",
            "02:00:00:00:01:02",
            "--interval-ms",
            "20",
            "--allow-vxlan",
            "--dedicated-interface",
        ],
        "vxlan_assess",
        "authenticated_mobility_sequence",
        2,
    )
}
