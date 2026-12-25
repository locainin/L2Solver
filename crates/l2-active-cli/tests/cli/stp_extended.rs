use std::error::Error;

use crate::namespace::{CliCase, run_cli_case};

const FIXTURE: &str = "../l2-active/tests/stp_extended/fixtures/veth.py";

fn run_case(
    mode: &str,
    test: &str,
    marker: &str,
    args: &str,
    expect: (&str, &str, &str, u64),
) -> Result<(), Box<dyn Error>> {
    let (operation, status, evidence_ptr, sends) = expect;
    run_cli_case(&CliCase {
        fixture: FIXTURE,
        mode,
        test,
        interface_env: "L2_TEST_STP_EXTENDED_INTERFACE",
        args,
        timeout_ms: "600",
        operation,
        status,
        sends,
        check_delivery_unconfirmed: false,
        evidence_ptr: Some(evidence_ptr),
        extra_env: &[],
        markers: &[marker, "peer_bpdu_delivered=true cleanup_confirmed=true"],
    })
}

#[test]
fn stp_load_cli_sends_exact_identity_sequence_and_observes_peer() -> Result<(), Box<dyn Error>> {
    run_case(
        "stp-load",
        "stp_extended::stp_load_cli_sends_exact_identity_sequence_and_observes_peer",
        "load_frames_captured=4",
        "stp load-assess --kind configuration --identity-count 4 \
         --allow-control-plane-load --dedicated-interface",
        (
            "stp_load_assess",
            "stp_activity_observed",
            "/observations",
            4,
        ),
    )
}

#[test]
fn stp_alternate_cli_sends_exact_burst_and_observes_peer() -> Result<(), Box<dyn Error>> {
    run_case(
        "stp-alternate",
        "stp_extended::stp_alternate_cli_sends_exact_burst_and_observes_peer",
        "alternate_frames_captured=3",
        "stp alternate-assess --root-mac 02:00:00:00:00:02 --root-path-cost 20000 \
         --port-number 7 --allow-role-advertisement --dedicated-interface",
        (
            "stp_alternate_assess",
            "stp_activity_observed",
            "/observations",
            3,
        ),
    )
}

#[test]
fn mstp_cli_sends_exact_region_profile_and_observes_peer() -> Result<(), Box<dyn Error>> {
    run_case(
        "mstp",
        "stp_extended::mstp_cli_sends_exact_region_profile_and_observes_peer",
        "mstp_frames_captured=3",
        "stp mstp-assess --external-root 02:00:00:00:00:02 --regional-root 02:00:00:00:00:03 \
         --region-name AUDIT-REGION --revision 9 --digest 5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a \
         --external-root-cost 19 --internal-root-cost 7 --port-number 4 --remaining-hops 20 \
         --sends 3 --allow-mstp-advertisement --dedicated-interface",
        (
            "mstp_assess",
            "same_region_peer_observed",
            "/peer_advertisements",
            3,
        ),
    )
}

#[test]
fn pvst_cli_sends_exact_vlan_matrix_and_observes_peer() -> Result<(), Box<dyn Error>> {
    run_case(
        "pvst",
        "stp_extended::pvst_cli_sends_exact_vlan_matrix_and_observes_peer",
        "pvst_frames_captured=2",
        "stp pvst-assess --root-mac 02:00:00:00:00:02 --vlan 10 --vlan 20 \
         --allow-pvst-advertisement --dedicated-interface",
        (
            "pvst_assess",
            "selected_vlan_peer_observed",
            "/peer_advertisements",
            2,
        ),
    )
}
