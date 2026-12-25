use std::error::Error;

use crate::namespace::{CliCase, run_cli_case};

const FIXTURE: &str = "../l2-active/tests/discovery/fixtures/extended_veth.py";

fn run_case(
    mode: &str,
    test: &str,
    marker: &str,
    args: &str,
    operation: &str,
    status: &str,
    timeout_ms: &str,
) -> Result<(), Box<dyn Error>> {
    run_cli_case(&CliCase {
        fixture: FIXTURE,
        mode,
        test,
        interface_env: "L2_TEST_DISCOVERY_EXTENDED_INTERFACE",
        args,
        timeout_ms,
        operation,
        status,
        sends: 2,
        check_delivery_unconfirmed: false,
        evidence_ptr: Some("/observations"),
        extra_env: &[],
        markers: &[
            marker,
            "peer_advertisement_delivered=true cleanup_confirmed=true",
        ],
    })
}

#[test]
fn cdp_refresh_cli_preserves_complete_profile_and_observes_peer() -> Result<(), Box<dyn Error>> {
    run_case(
        "cdp-refresh",
        "discovery_extended::cdp_refresh_cli_preserves_complete_profile_and_observes_peer",
        "cdp_frames_captured=2",
        "discovery refresh-cdp --device audit-switch --port Ethernet0 --version 1 \
         --hold-seconds 3 --capabilities 17 --address 192.0.2.10 --software L2Solver \
         --platform audit --sends 2 --allow-cdp-refresh --dedicated-interface",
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
        "discovery assess-lldp-med --port Audit0 --ttl-seconds 4 --application voice-signaling \
         --vlan 37 --priority 5 --dscp 46 --sends 2 --allow-lldp-med-advertisement \
         --dedicated-interface",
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
        "discovery assess-dcbx --port Audit0 --ttl-seconds 4 --ets-willing \
         --priority-to-class 0,1,2,3,4,5,6,7 --class-bandwidth 25,25,25,25,0,0,0,0 \
         --algorithms strict,ets,credit-based,vendor,strict,strict,strict,strict \
         --pfc-willing --macsec-bypass-capable --enabled-priorities 12 \
         --application 3:ethertype:0x8906 --application 4:tcp:3260 --sends 2 \
         --allow-dcbx-advertisement --dedicated-interface",
        "dcbx_assess",
        "peer_profile_matched",
        "2500",
    )
}
