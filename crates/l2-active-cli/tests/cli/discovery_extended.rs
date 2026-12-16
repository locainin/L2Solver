use std::error::Error;

const FIXTURE: &str = "../l2-active/tests/discovery/fixtures/extended_veth.py";

fn run_case(
    mode: &str,
    test: &str,
    marker: &str,
    args: &[&str],
    operation: &str,
    status: &str,
    timeout_ms: &str,
) -> Result<(), Box<dyn Error>> {
    if crate::namespace::child_mode(mode)? {
        let interface = std::env::var("L2_TEST_DISCOVERY_EXTENDED_INTERFACE")?;
        let mut full = args.to_vec();
        full.extend(["--interface", interface.as_str()]);
        let (report, _) = crate::namespace::run_cli_json(&full, timeout_ms)?;
        assert_eq!(crate::json_str(&report, "/operation")?, operation);
        assert_eq!(crate::json_str(&report, "/status")?, status);
        assert_eq!(crate::json_str(&report, "/completion")?, "complete");
        assert_eq!(crate::json_u64(&report, "/tx/accepted_packets")?, 2);
        assert!(crate::json_bool(&report, "/cleanup/confirmed")?);
        assert!(
            !crate::json_array(&report, "/observations")?.is_empty(),
            "assessment did not retain the owned-veth peer advertisement: {report}"
        );
        return Ok(());
    }
    crate::namespace::run_veth_fixture(
        FIXTURE,
        mode,
        test,
        &[],
        &[
            marker,
            "peer_advertisement_delivered=true cleanup_confirmed=true",
        ],
    )?;
    Ok(())
}

#[test]
fn cdp_refresh_cli_preserves_complete_profile_and_observes_peer() -> Result<(), Box<dyn Error>> {
    run_case(
        "cdp-refresh",
        "discovery_extended::cdp_refresh_cli_preserves_complete_profile_and_observes_peer",
        "cdp_frames_captured=2",
        &[
            "discovery",
            "refresh-cdp",
            "--device",
            "audit-switch",
            "--port",
            "Ethernet0",
            "--version",
            "1",
            "--hold-seconds",
            "3",
            "--capabilities",
            "17",
            "--address",
            "192.0.2.10",
            "--software",
            "L2Solver",
            "--platform",
            "audit",
            "--sends",
            "2",
            "--allow-cdp-refresh",
            "--dedicated-interface",
        ],
        "cdp_refresh_assess",
        "peer_cdp_observed",
        "6500",
    )
}

#[test]
fn lldp_med_cli_preserves_policy_and_observes_med_peer() -> Result<(), Box<dyn Error>> {
    run_case(
        "lldp-med",
        "discovery_extended::lldp_med_cli_preserves_policy_and_observes_med_peer",
        "lldp_med_frames_captured=2",
        &[
            "discovery",
            "assess-lldp-med",
            "--port",
            "Audit0",
            "--ttl-seconds",
            "4",
            "--application",
            "voice-signaling",
            "--vlan",
            "37",
            "--priority",
            "5",
            "--dscp",
            "46",
            "--sends",
            "2",
            "--allow-lldp-med-advertisement",
            "--dedicated-interface",
        ],
        "lldp_med_assess",
        "peer_med_observed",
        "2500",
    )
}

#[test]
fn dcbx_cli_preserves_qos_profile_and_compares_peer() -> Result<(), Box<dyn Error>> {
    run_case(
        "dcbx",
        "discovery_extended::dcbx_cli_preserves_qos_profile_and_compares_peer",
        "dcbx_frames_captured=2",
        &[
            "discovery",
            "assess-dcbx",
            "--port",
            "Audit0",
            "--ttl-seconds",
            "4",
            "--ets-willing",
            "--priority-to-class",
            "0,1,2,3,4,5,6,7",
            "--class-bandwidth",
            "25,25,25,25,0,0,0,0",
            "--algorithms",
            "strict,ets,credit-based,vendor,strict,strict,strict,strict",
            "--pfc-willing",
            "--macsec-bypass-capable",
            "--enabled-priorities",
            "12",
            "--application",
            "3:ethertype:0x8906",
            "--application",
            "4:tcp:3260",
            "--sends",
            "2",
            "--allow-dcbx-advertisement",
            "--dedicated-interface",
        ],
        "dcbx_assess",
        "peer_profile_matched",
        "2500",
    )
}
