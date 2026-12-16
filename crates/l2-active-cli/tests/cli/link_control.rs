use std::{
    error::Error,
    num::{NonZeroU8, NonZeroU32},
    time::Duration,
};

const FIXTURE: &str = "../l2-active/tests/link_control/fixtures/veth.py";

fn run_case(
    mode: &str,
    test: &str,
    marker: &str,
    args: &[&str],
    operation: &str,
    status: &str,
) -> Result<(), Box<dyn Error>> {
    if crate::namespace::child_mode(mode)? {
        let interface = std::env::var("L2_TEST_LINK_CONTROL_INTERFACE")?;
        let mut full = args.to_vec();
        full.extend(["--interface", interface.as_str()]);
        let (report, _) = crate::namespace::run_cli_json(&full, "600")?;
        assert_eq!(crate::json_str(&report, "/operation")?, operation);
        assert_eq!(crate::json_str(&report, "/status")?, status);
        assert_eq!(crate::json_str(&report, "/completion")?, "complete");
        assert_eq!(crate::json_u64(&report, "/tx/accepted_packets")?, 2);
        assert!(crate::json_bool(&report, "/cleanup/confirmed")?);
        assert!(
            !crate::json_array(&report, "/peer_claims")?.is_empty(),
            "assessment did not retain the owned-veth peer claim: {report}"
        );
        return Ok(());
    }
    let udld_hex = (mode == "udld")
        .then(|| udld_peer_frame().map(|bytes| crate::namespace::hex_encode(&bytes)))
        .transpose()?;
    let env: Vec<(&str, &str)> = udld_hex
        .as_deref()
        .map(|value| ("L2_TEST_UDLD_PEER_HEX", value))
        .into_iter()
        .collect();
    crate::namespace::run_veth_fixture(
        FIXTURE,
        mode,
        test,
        &env,
        &[marker, "peer_claim_delivered=true cleanup_confirmed=true"],
    )?;
    Ok(())
}

#[test]
fn lacp_cli_sends_exact_profile_and_observes_peer() -> Result<(), Box<dyn Error>> {
    run_case(
        "lacp",
        "link_control::lacp_cli_sends_exact_profile_and_observes_peer",
        "lacp_frames_captured=2",
        &[
            "link",
            "assess-lacp",
            "--partner-system",
            "02:00:00:00:00:02",
            "--actor-state",
            "63",
            "--partner-state",
            "7",
            "--collector-max-delay",
            "9",
            "--sends",
            "2",
            "--interval-ms",
            "100",
            "--allow-lacp-advertisement",
            "--dedicated-interface",
        ],
        "lacp_assess",
        "peer_lacp_observed",
    )
}

#[test]
fn pagp_cli_sends_exact_profile_and_observes_correlated_peer() -> Result<(), Box<dyn Error>> {
    run_case(
        "pagp",
        "link_control::pagp_cli_sends_exact_profile_and_observes_correlated_peer",
        "pagp_frames_captured=2",
        &[
            "link",
            "assess-pagp",
            "--local-port-ifindex",
            "1",
            "--local-group-ifindex",
            "101",
            "--partner-device",
            "02:00:00:00:00:01",
            "--partner-learn",
            "arbitrary",
            "--partner-port-ifindex",
            "2",
            "--partner-group-ifindex",
            "102",
            "--partner-count",
            "1",
            "--consistent-state",
            "--sends",
            "2",
            "--interval-ms",
            "100",
            "--allow-pagp-advertisement",
            "--dedicated-interface",
        ],
        "pagp_assess",
        "peer_pagp_observed",
    )
}

#[test]
fn udld_cli_sends_exact_sequence_and_observes_peer_echo() -> Result<(), Box<dyn Error>> {
    run_case(
        "udld",
        "link_control::udld_cli_sends_exact_sequence_and_observes_peer_echo",
        "udld_frames_captured=2",
        &[
            "link",
            "assess-udld",
            "--device",
            "LOCAL-DEVICE",
            "--port",
            "Gi0/1",
            "--device-name",
            "S1",
            "--recommended-timeout",
            "--message-interval",
            "7",
            "--timeout-interval",
            "5",
            "--initial-sequence",
            "11",
            "--sends",
            "2",
            "--interval-ms",
            "100",
            "--allow-udld-advertisement",
            "--dedicated-interface",
        ],
        "udld_assess",
        "peer_echo_observed",
    )
}

fn udld_peer_frame() -> Result<Vec<u8>, Box<dyn Error>> {
    let probe = l2_active::udld::UdldProbe::new(
        l2_onpath::MacAddress::new([2, 0, 0, 0, 0, 2])?,
        l2_active::udld::UdldOpcode::Probe,
        l2_active::udld::UdldFlags::new(true, false),
        l2_active::udld::UdldIdentity::new(b"PEER-DEVICE", b"Gi0/2")?,
        b"P1",
        Some(l2_active::udld::UdldIdentity::new(
            b"LOCAL-DEVICE",
            b"Gi0/1",
        )?),
        NonZeroU8::new(7).ok_or("zero message interval")?,
        Some(NonZeroU8::new(5).ok_or("zero timeout")?),
        NonZeroU32::new(1).ok_or("zero sequence")?,
        NonZeroU8::MIN,
        Duration::from_millis(100),
        l2_active::Limits::new(Duration::from_secs(2), 32, 65_536)?,
    )?;
    Ok(probe.frame().to_vec())
}
