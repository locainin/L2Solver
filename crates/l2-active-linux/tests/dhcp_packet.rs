#![cfg(target_os = "linux")]

use l2_active::{
    ActiveLink, Limits, StopReason,
    dhcp::{DhcpProbe, DhcpStatus},
};
use l2_active_linux::{HelperLink, InterfaceSelector, discover};
use l2_onpath::MacAddress;
use std::{
    error::Error,
    io::{self, Read},
    net::Ipv4Addr,
    num::NonZeroU32,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

#[path = "support/probe_fixture.rs"]
mod support;

const PARENT_TEST: &str = "owned_veth_carries_one_typed_discover_and_correlated_offer";

#[test]
fn owned_veth_carries_one_typed_discover_and_correlated_offer() -> Result<(), Box<dyn Error>> {
    if support::child_mode::selected(PARENT_TEST)? {
        return owned_namespace_child_performs_one_dhcp_discover();
    }
    support::run_fixture(
        "../l2-active/tests/dhcp/fixtures/veth.py",
        PARENT_TEST,
        &[],
        &["request_captured=true offer_captured=true cleanup_confirmed=true"],
    )
}

fn owned_namespace_child_performs_one_dhcp_discover() -> Result<(), Box<dyn Error>> {
    support::assert_owned()?;
    let selector = InterfaceSelector::new(&std::env::var("L2_TEST_DHCP_INTERFACE")?)?;
    let info = discover(&selector)?;
    assert!(
        info.ipv4_assignments().is_empty(),
        "DHCP discovery must work before IPv4 assignment"
    );
    let limits = Limits::new(Duration::from_millis(900), 256, 65_536)?;
    let probe = DhcpProbe::new(
        MacAddress::new(info.mac())?,
        fresh_transaction()?,
        None,
        limits,
    )?;
    let cancelled = AtomicBool::new(false);
    let mut link = HelperLink::open_dhcp(
        &support::helper_path()?,
        &selector,
        &info,
        &probe,
        Instant::now() + limits.timeout(),
        &cancelled,
    )?;
    let deadline = link.deadline();
    let mut changed: [u8; 342] = probe
        .frame()
        .try_into()
        .map_err(|_| io::Error::other("unexpected request length"))?;
    if let Some(byte) = changed.first_mut() {
        *byte ^= 1;
    }
    assert_eq!(
        link.send(&changed, deadline, &cancelled)
            .err()
            .map(|e| e.kind()),
        Some(io::ErrorKind::PermissionDenied)
    );
    let report = probe.run_until(&mut link, &cancelled, deadline)?;
    assert_eq!(
        (
            report.summary().sent_packets(),
            report.summary().sent_bytes()
        ),
        (1, 342)
    );
    assert_eq!(
        report.summary().stop_reason(),
        StopReason::Deadline,
        "report: {report:?}"
    );
    assert_eq!(report.status(), DhcpStatus::Observed, "report: {report:?}");
    assert!(report.observations().iter().any(|offer| {
        offer.server_identifier() == Ipv4Addr::new(192, 0, 2, 1)
            && offer.offered_address() == Ipv4Addr::new(192, 0, 2, 10)
    }));
    assert_eq!(
        (
            report.summary().capture_loss(),
            report.summary().capture_backlog()
        ),
        (Some(0), Some(false))
    );
    assert_eq!(
        link.send(
            probe.frame(),
            Instant::now() + Duration::from_millis(200),
            &cancelled
        )
        .err()
        .map(|e| e.kind()),
        Some(io::ErrorKind::PermissionDenied)
    );
    link.close()?;
    Ok(())
}

fn fresh_transaction() -> io::Result<NonZeroU32> {
    let mut random = std::fs::File::open("/dev/urandom")?;
    for _ in 0..4 {
        let mut bytes = [0_u8; 4];
        random.read_exact(&mut bytes)?;
        if let Some(value) = NonZeroU32::new(u32::from_ne_bytes(bytes)) {
            return Ok(value);
        }
    }
    Err(io::Error::other(
        "random source repeatedly returned a zero transaction",
    ))
}
