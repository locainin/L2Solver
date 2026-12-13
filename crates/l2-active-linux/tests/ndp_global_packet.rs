#![cfg(target_os = "linux")]

use l2_active::{Limits, NeighborStatus, StopReason};
use l2_active_linux::{HelperLink, InterfaceSelector, ndp};
use l2_onpath::MacAddress;
use std::{
    error::Error,
    fs, io,
    net::Ipv6Addr,
    path::Path,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

#[path = "support/probe_fixture.rs"]
mod support;

const PARENT_TEST: &str = "global_direct_route_sends_one_solicitation_and_observes_a_reply";

fn run_fixture(case: &str) -> Result<(), Box<dyn Error>> {
    support::run_fixture(
        "../l2-active/tests/ndp/fixtures/global_veth.py",
        PARENT_TEST,
        &[("L2_TEST_NDP_GLOBAL_CASE", Some(case))],
        &["route_case_confirmed=true cleanup_confirmed=true"],
    )
}

#[test]
fn global_direct_route_sends_one_solicitation_and_observes_a_reply() -> Result<(), Box<dyn Error>> {
    if support::child_mode::selected(PARENT_TEST)? {
        return owned_global_ndp_child();
    }
    run_fixture("direct")
}

#[test]
fn global_address_prefix_without_a_route_does_not_authorize_a_send() -> Result<(), Box<dyn Error>> {
    run_fixture("no_route")
}

#[test]
fn global_gateway_route_does_not_authorize_a_send() -> Result<(), Box<dyn Error>> {
    run_fixture("gateway")
}

#[test]
fn global_route_on_another_interface_does_not_authorize_a_send() -> Result<(), Box<dyn Error>> {
    run_fixture("other_interface")
}

#[test]
fn global_route_removed_after_open_prevents_the_send() -> Result<(), Box<dyn Error>> {
    run_fixture("route_removed")
}

fn owned_global_ndp_child() -> Result<(), Box<dyn Error>> {
    support::assert_owned()?;
    let case = std::env::var("L2_TEST_NDP_GLOBAL_CASE")?;
    let selector = InterfaceSelector::new(&std::env::var("L2_TEST_NDP_INTERFACE")?)?;
    let info = ndp::discover(&selector)?;
    let (source, target): (Ipv6Addr, Ipv6Addr) =
        ("2001:db8:1::1".parse()?, "2001:db8:1::2".parse()?);
    let expected = MacAddress::new([2, 0, 0, 0, 0, 2])?;
    let limits = Limits::new(Duration::from_secs(2), 128, 65_536)?;
    // A candidate is not permission to send until the worker proves the route
    let probe = ndp::prepare(&info, Some(source), target, Some(expected), limits)?;
    let cancelled = AtomicBool::new(false);
    let opened = HelperLink::open_ndp(
        &support::helper_path()?,
        &selector,
        &info,
        &probe,
        Instant::now() + limits.timeout(),
        &cancelled,
    );
    if matches!(case.as_str(), "no_route" | "gateway" | "other_interface") {
        let error = opened.err().ok_or("unproved route was admitted")?;
        assert!(
            matches!(
                error.kind(),
                io::ErrorKind::Unsupported
                    | io::ErrorKind::NetworkUnreachable
                    | io::ErrorKind::HostUnreachable
            ),
            "unexpected admission failure: {error}"
        );
        return Ok(());
    }
    let mut link = opened?;
    let deadline = link.deadline();
    if case == "route_removed" {
        fs::write(
            std::env::var_os("L2_TEST_NDP_READY").ok_or("missing ready path")?,
            b"ready",
        )?;
        let go = std::env::var_os("L2_TEST_NDP_GO").ok_or("missing go path")?;
        while !Path::new(&go).exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(Path::new(&go).exists(), "route mutation was not confirmed");
    }
    let report = probe.run_until(&mut link, &cancelled, deadline)?;
    if case == "route_removed" {
        assert_eq!(
            (
                report.summary().sent_packets(),
                report.summary().stop_reason()
            ),
            (0, StopReason::TransportError),
            "{report:?}"
        );
    } else {
        assert_eq!(
            (report.summary().sent_packets(), report.status()),
            (1, NeighborStatus::Observed),
            "{report:?}"
        );
        assert!(
            report
                .observations()
                .iter()
                .any(|item| item.mac() == expected)
        );
    }
    link.close()?;
    Ok(())
}
