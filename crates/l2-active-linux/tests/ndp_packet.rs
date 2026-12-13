#![cfg(target_os = "linux")]

use l2_active::{ActiveLink, Limits, NeighborStatus, StopReason};
use l2_active_linux::{HelperLink, InterfaceSelector, ndp};
use l2_onpath::MacAddress;
use std::{
    error::Error,
    io,
    net::Ipv6Addr,
    path::Path,
    process::Command,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

#[path = "support/probe_fixture.rs"]
mod support;

const FIXTURE: &str = "../l2-active/tests/ndp/fixtures/veth.py";
const MARKER: &str = "request_captured=true advertisement_captured=true cleanup_confirmed=true";
const PARENT_TEST: &str = "owned_veth_carries_one_typed_link_local_solicitation_and_advertisement";

#[test]
fn ndp_fixture_witnesses_synthetic_exchange_and_cleanup() -> Result<(), Box<dyn Error>> {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE);
    let output = Command::new("python3").arg(fixture).output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "fixture self-check failed: {stdout} {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains(MARKER));
    Ok(())
}

#[test]
fn ndp_fixture_rejects_a_command_that_sends_no_solicitation() -> Result<(), Box<dyn Error>> {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE);
    let output = Command::new("python3")
        .arg(fixture)
        .args(["--", "python3", "-c", "pass"])
        .output()?;
    assert!(
        !output.status.success(),
        "a silent command must fail the fixture"
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("requests=0"));
    Ok(())
}

#[test]
fn owned_veth_carries_one_typed_link_local_solicitation_and_advertisement()
-> Result<(), Box<dyn Error>> {
    if support::child_mode::selected(PARENT_TEST)? {
        return owned_namespace_child_performs_one_link_local_ndp_probe();
    }
    run_owned_veth(None)
}

#[test]
fn owned_veth_counts_only_frames_admitted_by_the_ndp_filter() -> Result<(), Box<dyn Error>> {
    for candidate in ["fragment", "other-target", "bad-hop"] {
        run_owned_veth(Some(candidate))?;
    }
    Ok(())
}

fn run_owned_veth(filter_noise: Option<&str>) -> Result<(), Box<dyn Error>> {
    let witness = filter_noise.map(|c| format!("filter_noise_witnessed={c}"));
    let mut markers = vec![MARKER];
    if let Some(ref w) = witness {
        markers.push(w);
    }
    support::run_fixture(
        FIXTURE,
        PARENT_TEST,
        &[("L2_TEST_NDP_FILTER_NOISE", filter_noise)],
        &markers,
    )
}

fn owned_namespace_child_performs_one_link_local_ndp_probe() -> Result<(), Box<dyn Error>> {
    support::assert_owned()?;
    let selector = InterfaceSelector::new(&std::env::var("L2_TEST_NDP_INTERFACE")?)?;
    let info = ndp::discover(&selector)?;
    let (source, target): (Ipv6Addr, Ipv6Addr) = ("fe80::1".parse()?, "fe80::2".parse()?);
    let peer_mac = MacAddress::new([2, 0, 0, 0, 0, 2])?;
    let limits = Limits::new(Duration::from_millis(900), 128, 65_536)?;
    let probe = ndp::prepare(&info, Some(source), target, Some(peer_mac), limits)?;
    let cancelled = AtomicBool::new(false);
    let mut link = HelperLink::open_ndp(
        &support::helper_path()?,
        &selector,
        &info,
        &probe,
        Instant::now() + limits.timeout(),
        &cancelled,
    )?;
    let deadline = link.deadline();
    let mut changed: [u8; 86] = probe.frame().try_into().map_err(io::Error::other)?;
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
        (1, 86)
    );
    assert_eq!(
        report.summary().stop_reason(),
        StopReason::Deadline,
        "{report:?}"
    );
    assert_eq!(report.status(), NeighborStatus::Observed, "{report:?}");
    if let Ok(candidate) = std::env::var("L2_TEST_NDP_FILTER_NOISE") {
        let expected = match candidate.as_str() {
            "fragment" | "other-target" => 0,
            "bad-hop" => 1,
            _ => return Err("unknown filter candidate".into()),
        };
        assert_eq!(report.unmatched_packets(), expected, "{report:?}");
    }
    assert!(report.observations().iter().any(|item| {
        item.mac() == peer_mac
            && item.source_ip() == target
            && item.frame().metadata().linux_interface() == Some(info.interface().identity())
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
