use super::{Intent, IntentKind, test_fixture};
use l2_active::{Limits, dhcp::DhcpReleaseProbe};
use l2_onpath::MacAddress;
use std::{net::Ipv4Addr, num::NonZeroU32, time::Duration};

fn interface() -> Result<crate::InterfaceInfo, Box<dyn std::error::Error>> {
    test_fixture::ipv4(0x1001)
}

#[test]
fn release_intent_retains_only_typed_endpoints() -> Result<(), Box<dyn std::error::Error>> {
    let probe = DhcpReleaseProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        Ipv4Addr::new(192, 0, 2, 10),
        MacAddress::new([2, 0, 0, 0, 0, 2])?,
        Ipv4Addr::new(192, 0, 2, 1),
        NonZeroU32::new(7).ok_or("zero transaction")?,
        Limits::new(Duration::from_secs(2), 10, 4096)?,
    )?;
    let intent = Intent::dhcp_release(&probe)?;
    assert_eq!(intent.tag(), 23);
    assert_eq!(intent.frame(), probe.frame());
    assert_eq!(intent.max_sends(), 1);
    assert_eq!(intent.minimum_send_interval(), Duration::ZERO);
    let IntentKind::DhcpRelease {
        client_ip,
        server_mac,
        server_ip,
        transaction,
    } = intent.kind()
    else {
        return Err("expected DHCP release intent".into());
    };
    assert_eq!(*client_ip, probe.client_ip());
    assert_eq!(*server_mac, probe.server_mac());
    assert_eq!(*server_ip, probe.server_ip());
    assert_eq!(*transaction, probe.transaction());
    intent.validate(&interface()?)?;
    Ok(())
}

#[test]
fn release_intent_rejects_an_unassigned_client() -> Result<(), Box<dyn std::error::Error>> {
    let probe = DhcpReleaseProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        Ipv4Addr::new(192, 0, 2, 20),
        MacAddress::new([2, 0, 0, 0, 0, 2])?,
        Ipv4Addr::new(192, 0, 2, 1),
        NonZeroU32::new(7).ok_or("zero transaction")?,
        Limits::new(Duration::from_secs(2), 10, 4096)?,
    )?;
    let error = Intent::dhcp_release(&probe)?
        .validate(&interface()?)
        .err()
        .ok_or("unassigned client was accepted")?;
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    Ok(())
}
