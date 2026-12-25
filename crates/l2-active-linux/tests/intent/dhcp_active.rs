use super::{Intent, IntentKind, test_fixture};
use crate::{
    ActiveAssessmentAcknowledgement, HelperLink, InterfaceSelector,
    test_fixtures::{ack, limits},
};
use l2_active::dhcp::{
    DHCP_DISCOVER_LOAD_INTERVAL, DhcpDiscoverLoadProbe, DhcpRogueServerProbe,
    DhcpServerFinalResponse, DhcpServerLease, DhcpServerScope,
};
use l2_core::MacAddress;
use std::{
    net::Ipv4Addr,
    num::NonZeroU32,
    path::Path,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

#[test]
fn discover_load_authorizes_only_the_indexed_sequence() -> Result<(), Box<dyn std::error::Error>> {
    let probe = DhcpDiscoverLoadProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        NonZeroU32::new(7).ok_or("zero transaction")?,
        4,
        limits(2)?,
    )?;
    let intent = Intent::dhcp_discover_load(&probe, ack()?)?;
    assert_eq!(intent.tag(), 36);
    assert_eq!(intent.max_sends(), 4);
    assert_eq!(intent.minimum_send_interval(), DHCP_DISCOVER_LOAD_INTERVAL);
    for (attempt, frame) in probe.frames().iter().enumerate() {
        assert_eq!(
            intent.expected_frame(u8::try_from(attempt)?),
            Some(frame.as_slice())
        );
    }
    assert_eq!(intent.expected_frame(4), None);
    assert!(matches!(intent.kind(), IntentKind::DhcpDiscoverLoad { .. }));
    intent.validate(&test_fixture::ipv4(0x1003)?)?;
    Ok(())
}

#[test]
fn rogue_server_authorizes_offer_then_terminal_response() -> Result<(), Box<dyn std::error::Error>>
{
    let server = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let scope = DhcpServerScope::new(
        server,
        Ipv4Addr::new(192, 0, 2, 10),
        MacAddress::new([2, 0, 0, 0, 0, 2])?,
        NonZeroU32::new(9).ok_or("zero transaction")?,
    )?;
    let lease = DhcpServerLease::new(
        Ipv4Addr::new(192, 0, 2, 20),
        Ipv4Addr::new(255, 255, 255, 0),
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(192, 0, 2, 53),
        3_600,
        1_800,
        "audit.example",
    )?;
    let probe = DhcpRogueServerProbe::new(scope, lease, DhcpServerFinalResponse::Ack, limits(2)?)?;
    let intent = Intent::dhcp_rogue_server(&probe, ack()?)?;
    assert_eq!(intent.tag(), 37);
    assert_eq!(intent.max_sends(), 2);
    assert_eq!(intent.expected_frame(0), Some(probe.offer_frame()));
    assert_eq!(intent.expected_frame(1), Some(probe.ack_frame()));
    assert_eq!(intent.expected_frame(2), None);
    intent.validate(&test_fixture::ipv4(0x1003)?)?;
    Ok(())
}

#[test]
fn dhcp_active_requires_broadcast_not_multicast_capability()
-> Result<(), Box<dyn std::error::Error>> {
    let probe = DhcpDiscoverLoadProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        NonZeroU32::new(7).ok_or("zero transaction")?,
        2,
        limits(2)?,
    )?;
    let intent = Intent::dhcp_discover_load(&probe, ack()?)?;

    // Linux IFF_UP | IFF_BROADCAST is sufficient for a DHCP broadcast operation
    intent.validate(&test_fixture::ipv4(0x0003)?)?;

    // Linux IFF_UP | IFF_MULTICAST must not substitute for broadcast support
    let Err(error) = intent.validate(&test_fixture::ipv4(0x1001)?) else {
        return Err("DHCP broadcast operation accepted an interface without IFF_BROADCAST".into());
    };
    assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
    assert!(error.to_string().contains("broadcast-capable"));
    Ok(())
}

#[test]
fn dhcp_active_helper_api_requires_both_operator_acknowledgements()
-> Result<(), Box<dyn std::error::Error>> {
    let interface = test_fixture::ipv4(0x1003)?;
    let selector = InterfaceSelector::new("veth0")?;
    let missing = Path::new("/proc/self/fd/no-such-active-helper");
    let cancelled = AtomicBool::new(false);
    let deadline = Instant::now() + Duration::from_secs(1);
    let load = DhcpDiscoverLoadProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        NonZeroU32::new(7).ok_or("zero transaction")?,
        2,
        limits(2)?,
    )?;

    for (allow_disruption, dedicated_interface) in [(false, false), (true, false), (false, true)] {
        let error = ActiveAssessmentAcknowledgement::new(allow_disruption, dedicated_interface)
            .err()
            .ok_or("missing DHCP acknowledgement was accepted")?;
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }
    let acknowledgement = ActiveAssessmentAcknowledgement::new(true, true)?;
    let load_error = HelperLink::open_dhcp_discover_load(
        missing,
        &selector,
        &interface,
        &load,
        acknowledgement,
        deadline,
        &cancelled,
    )
    .err()
    .ok_or("missing helper unexpectedly opened")?;
    assert_ne!(load_error.kind(), std::io::ErrorKind::PermissionDenied);

    let scope = DhcpServerScope::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        Ipv4Addr::new(192, 0, 2, 10),
        MacAddress::new([2, 0, 0, 0, 0, 2])?,
        NonZeroU32::new(9).ok_or("zero transaction")?,
    )?;
    let lease = DhcpServerLease::new(
        Ipv4Addr::new(192, 0, 2, 20),
        Ipv4Addr::new(255, 255, 255, 0),
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(192, 0, 2, 53),
        3_600,
        1_800,
        "audit.example",
    )?;
    let server = DhcpRogueServerProbe::new(scope, lease, DhcpServerFinalResponse::Ack, limits(2)?)?;
    let error = HelperLink::open_dhcp_rogue_server(
        missing,
        &selector,
        &interface,
        &server,
        acknowledgement,
        deadline,
        &cancelled,
    )
    .err()
    .ok_or("missing helper unexpectedly opened")?;
    assert_ne!(error.kind(), std::io::ErrorKind::PermissionDenied);
    Ok(())
}
