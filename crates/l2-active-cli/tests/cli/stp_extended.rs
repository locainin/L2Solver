use std::error::Error;

const FIXTURE: &str = "../l2-active/tests/stp_extended/fixtures/veth.py";

struct Expect<'a> {
    operation: &'a str,
    status: &'a str,
    evidence_ptr: &'a str,
    sends: u64,
}

fn run_case(
    mode: &str,
    test: &str,
    marker: &str,
    args: &[&str],
    expect: &Expect<'_>,
) -> Result<(), Box<dyn Error>> {
    if crate::namespace::child_mode(mode)? {
        let interface = std::env::var("L2_TEST_STP_EXTENDED_INTERFACE")?;
        let mut full = args.to_vec();
        full.extend(["--interface", interface.as_str()]);
        let (report, _) = crate::namespace::run_cli_json(&full, "600")?;
        assert_eq!(crate::json_str(&report, "/operation")?, expect.operation);
        assert_eq!(crate::json_str(&report, "/status")?, expect.status);
        assert_eq!(crate::json_str(&report, "/completion")?, "complete");
        assert_eq!(
            crate::json_u64(&report, "/tx/accepted_packets")?,
            expect.sends
        );
        assert!(crate::json_bool(&report, "/cleanup/confirmed")?);
        assert!(
            !crate::json_array(&report, expect.evidence_ptr)?.is_empty(),
            "assessment did not correlate the owned-veth peer response: {report}"
        );
        return Ok(());
    }
    crate::namespace::run_veth_fixture(
        FIXTURE,
        mode,
        test,
        &[],
        &[marker, "peer_bpdu_delivered=true cleanup_confirmed=true"],
    )?;
    Ok(())
}

#[test]
fn stp_load_cli_sends_exact_identity_sequence_and_observes_peer() -> Result<(), Box<dyn Error>> {
    run_case(
        "stp-load",
        "stp_extended::stp_load_cli_sends_exact_identity_sequence_and_observes_peer",
        "load_frames_captured=4",
        &[
            "stp",
            "load-assess",
            "--kind",
            "configuration",
            "--identity-count",
            "4",
            "--allow-control-plane-load",
            "--dedicated-interface",
        ],
        &Expect {
            operation: "stp_load_assess",
            status: "stp_activity_observed",
            evidence_ptr: "/observations",
            sends: 4,
        },
    )
}

#[test]
fn stp_alternate_cli_sends_exact_burst_and_observes_peer() -> Result<(), Box<dyn Error>> {
    run_case(
        "stp-alternate",
        "stp_extended::stp_alternate_cli_sends_exact_burst_and_observes_peer",
        "alternate_frames_captured=3",
        &[
            "stp",
            "alternate-assess",
            "--root-mac",
            "02:00:00:00:00:02",
            "--root-path-cost",
            "20000",
            "--port-number",
            "7",
            "--allow-role-advertisement",
            "--dedicated-interface",
        ],
        &Expect {
            operation: "stp_alternate_assess",
            status: "stp_activity_observed",
            evidence_ptr: "/observations",
            sends: 3,
        },
    )
}

#[test]
fn mstp_cli_sends_exact_region_profile_and_observes_peer() -> Result<(), Box<dyn Error>> {
    run_case(
        "mstp",
        "stp_extended::mstp_cli_sends_exact_region_profile_and_observes_peer",
        "mstp_frames_captured=3",
        &[
            "stp",
            "mstp-assess",
            "--external-root",
            "02:00:00:00:00:02",
            "--regional-root",
            "02:00:00:00:00:03",
            "--region-name",
            "AUDIT-REGION",
            "--revision",
            "9",
            "--digest",
            "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
            "--external-root-cost",
            "19",
            "--internal-root-cost",
            "7",
            "--port-number",
            "4",
            "--remaining-hops",
            "20",
            "--sends",
            "3",
            "--allow-mstp-advertisement",
            "--dedicated-interface",
        ],
        &Expect {
            operation: "mstp_assess",
            status: "same_region_peer_observed",
            evidence_ptr: "/peer_advertisements",
            sends: 3,
        },
    )
}

#[test]
fn pvst_cli_sends_exact_vlan_matrix_and_observes_peer() -> Result<(), Box<dyn Error>> {
    run_case(
        "pvst",
        "stp_extended::pvst_cli_sends_exact_vlan_matrix_and_observes_peer",
        "pvst_frames_captured=2",
        &[
            "stp",
            "pvst-assess",
            "--root-mac",
            "02:00:00:00:00:02",
            "--vlan",
            "10",
            "--vlan",
            "20",
            "--allow-pvst-advertisement",
            "--dedicated-interface",
        ],
        &Expect {
            operation: "pvst_assess",
            status: "selected_vlan_peer_observed",
            evidence_ptr: "/peer_advertisements",
            sends: 2,
        },
    )
}
