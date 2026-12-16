use std::{
    error::Error,
    net::Ipv4Addr,
    num::{NonZeroU8, NonZeroU16},
    time::Duration,
};

const FIXTURE: &str = "../l2-active/tests/first_hop/extended/fixtures/veth.py";

fn run_case(
    mode: &str,
    test: &str,
    peer: impl FnOnce() -> Result<Vec<u8>, Box<dyn Error>>,
    args: &[&str],
    operation: &str,
    status: &str,
    evidence_path: &str,
) -> Result<(), Box<dyn Error>> {
    if crate::namespace::child_mode(mode)? {
        let interface = std::env::var("L2_TEST_FIRST_HOP_INTERFACE")?;
        let mut full = args.to_vec();
        full.extend(["--interface", interface.as_str()]);
        let (report, _) = crate::namespace::run_cli_json(&full, "600")?;
        assert_eq!(crate::json_str(&report, "/operation")?, operation);
        assert_eq!(crate::json_str(&report, "/status")?, status);
        assert_eq!(crate::json_str(&report, "/completion")?, "complete");
        assert_eq!(crate::json_u64(&report, "/tx/accepted_packets")?, 2);
        assert!(crate::json_bool(&report, "/cleanup/confirmed")?);
        let evidence = report
            .pointer(evidence_path)
            .ok_or("missing peer evidence")?;
        assert!(
            evidence.as_u64().is_some_and(|v| v != 0)
                || evidence.as_array().is_some_and(|v| !v.is_empty()),
            "assessment did not retain the owned-veth peer frame: {report}"
        );
        return Ok(());
    }
    let hex = crate::namespace::hex_encode(&peer()?);
    crate::namespace::run_veth_fixture(
        FIXTURE,
        mode,
        test,
        &[("L2_TEST_FIRST_HOP_PEER_HEX", &hex)],
        &[
            "frames_captured=2",
            "peer_frame_delivered=true cleanup_confirmed=true",
        ],
    )?;
    Ok(())
}

#[test]
fn hsrp_advertisement_cli_transmits_and_observes_peer() -> Result<(), Box<dyn Error>> {
    run_case(
        "hsrp-advertise",
        "first_hop_extended::hsrp_advertisement_cli_transmits_and_observes_peer",
        peer_hsrp,
        &[
            "hsrp",
            "advertise",
            "--virtual-ip",
            "192.0.2.1",
            "--source-ip",
            "192.0.2.10",
            "--group",
            "7",
            "--hello-seconds",
            "1",
            "--hold-seconds",
            "3",
            "--priority",
            "120",
            "--sends",
            "2",
            "--interval-ms",
            "100",
            "--allow-hsrp-advertisement",
            "--dedicated-interface",
        ],
        "hsrp_advertise",
        "peer_advertisement_observed",
        "/peer_advertisements",
    )
}

#[test]
fn vrrp_v3_cli_transmits_and_observes_peer() -> Result<(), Box<dyn Error>> {
    run_case(
        "vrrp-advertise",
        "first_hop_extended::vrrp_v3_cli_transmits_and_observes_peer",
        peer_vrrp,
        &[
            "vrrp",
            "advertise",
            "--source-ip",
            "192.0.2.10",
            "--virtual-ip",
            "192.0.2.1",
            "--vrid",
            "11",
            "--priority",
            "110",
            "--sends",
            "2",
            "--interval-ms",
            "100",
            "--allow-vrrp-advertisement",
            "--dedicated-interface",
        ],
        "vrrp_v3_advertise",
        "peer_advertisement_observed",
        "/peer_advertisements",
    )
}

#[test]
fn vrrp_v3_ipv6_cli_transmits_and_observes_peer() -> Result<(), Box<dyn Error>> {
    run_case(
        "vrrp6-advertise",
        "first_hop_extended::vrrp_v3_ipv6_cli_transmits_and_observes_peer",
        peer_vrrp6,
        &[
            "vrrp",
            "advertise",
            "--source-ip",
            "fe80::10",
            "--virtual-ip",
            "2001:db8::1",
            "--vrid",
            "12",
            "--priority",
            "110",
            "--sends",
            "2",
            "--interval-ms",
            "100",
            "--allow-vrrp-advertisement",
            "--dedicated-interface",
        ],
        "vrrp_v3_advertise",
        "peer_advertisement_observed",
        "/peer_advertisements",
    )
}

#[test]
fn glbp_cli_transmits_and_observes_peer() -> Result<(), Box<dyn Error>> {
    run_case(
        "glbp-advertise",
        "first_hop_extended::glbp_cli_transmits_and_observes_peer",
        peer_glbp,
        &[
            "glbp",
            "advertise",
            "--virtual-ip",
            "192.0.2.1",
            "--source-ip",
            "192.0.2.10",
            "--group",
            "17",
            "--priority",
            "120",
            "--hello-ms",
            "100",
            "--hold-ms",
            "300",
            "--redirect-seconds",
            "600",
            "--forwarder-timeout-seconds",
            "1200",
            "--sends",
            "2",
            "--allow-glbp-advertisement",
            "--dedicated-interface",
        ],
        "glbp_advertise",
        "peer_hello_observed",
        "/observations",
    )
}

fn limits() -> Result<l2_active::Limits, Box<dyn Error>> {
    Ok(l2_active::Limits::new(Duration::from_secs(2), 32, 65_536)?)
}

fn peer_hsrp() -> Result<Vec<u8>, Box<dyn Error>> {
    let probe = l2_active::first_hop::hsrp::HsrpAdvertisementProbe::new(
        l2_onpath::MacAddress::new([2, 0, 0, 0, 0, 2])?,
        Ipv4Addr::new(192, 0, 2, 20),
        l2_active::first_hop::hsrp::HsrpAdvertisementProfile::new(
            Ipv4Addr::new(192, 0, 2, 1),
            7,
            1,
            3,
            100,
            l2_active::first_hop::hsrp::HsrpOpcode::Hello,
            l2_active::first_hop::hsrp::HsrpState::Standby,
            *b"cisco\0\0\0",
        )?,
        NonZeroU8::MIN,
        Duration::from_millis(100),
        limits()?,
    )?;
    Ok(probe.frame().to_vec())
}

fn peer_vrrp() -> Result<Vec<u8>, Box<dyn Error>> {
    let probe = l2_active::first_hop::vrrp::VrrpV3Probe::ipv4(
        Ipv4Addr::new(192, 0, 2, 20),
        NonZeroU8::new(11).ok_or("zero VRID")?,
        100,
        NonZeroU16::new(100).ok_or("zero interval")?,
        &[Ipv4Addr::new(192, 0, 2, 1)],
        NonZeroU8::MIN,
        Duration::from_millis(100),
        limits()?,
    )?;
    Ok(probe.frame().to_vec())
}

fn peer_vrrp6() -> Result<Vec<u8>, Box<dyn Error>> {
    let probe = l2_active::first_hop::vrrp::VrrpV3Probe::ipv6(
        "fe80::20".parse()?,
        NonZeroU8::new(12).ok_or("zero VRID")?,
        100,
        NonZeroU16::new(100).ok_or("zero interval")?,
        &["2001:db8::1".parse()?],
        NonZeroU8::MIN,
        Duration::from_millis(100),
        limits()?,
    )?;
    Ok(probe.frame().to_vec())
}

fn peer_glbp() -> Result<Vec<u8>, Box<dyn Error>> {
    let probe = l2_active::first_hop::glbp::GlbpProbe::new(
        l2_onpath::MacAddress::new([2, 0, 0, 0, 0, 2])?,
        Ipv4Addr::new(192, 0, 2, 20),
        l2_active::first_hop::glbp::GlbpProfile::new(
            17,
            Ipv4Addr::new(192, 0, 2, 1),
            l2_active::first_hop::glbp::GlbpGatewayState::Speak,
            100,
            100,
            300,
            600,
            1_200,
        )?,
        NonZeroU8::new(2).ok_or("zero sends")?,
        limits()?,
    )?;
    Ok(probe.frame().to_vec())
}
