#![cfg(target_os = "linux")]

use l2_active::{ActiveLink, ArpProbe, Limits, NeighborStatus, ReceiveEvent, StopReason};
use l2_active_linux::{HelperLink, InterfaceInfo, InterfaceSelector, discover};
use l2_onpath::MacAddress;
use std::{
    error::Error,
    net::Ipv4Addr,
    os::unix::fs::MetadataExt,
    path::Path,
    process::Command,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

#[path = "support/child_mode.rs"]
mod child_mode;

const PARENT_TEST: &str = "owned_veth_carries_one_real_arp_probe_and_confirms_cleanup";
const CHILD_MODE: &str = "arp";

#[test]
fn arp_fixture_child_is_not_discovered_as_a_test() -> Result<(), Box<dyn Error>> {
    let output = Command::new(std::env::current_exe()?)
        .arg("--list")
        .output()?;
    assert!(output.status.success(), "test discovery failed: {output:?}");
    assert!(
        !String::from_utf8(output.stdout)?
            .contains("owned_namespace_child_performs_one_arp_probe: test")
    );
    Ok(())
}

#[test]
fn arp_child_mode_rejects_the_parent_network_namespace() -> Result<(), Box<dyn Error>> {
    let namespace = std::fs::metadata("/proc/thread-self/ns/net")?;
    let output = Command::new(std::env::current_exe()?)
        .args(["--exact", PARENT_TEST, "--nocapture"])
        .env(child_mode::ENV, CHILD_MODE)
        .env("L2_TEST_PARENT_NET_DEVICE", namespace.dev().to_string())
        .env("L2_TEST_PARENT_NET_INODE", namespace.ino().to_string())
        .output()?;
    assert!(
        !output.status.success(),
        "child mode accepted the parent network namespace"
    );
    Ok(())
}

#[test]
fn arp_child_mode_rejects_an_unknown_selector() -> Result<(), Box<dyn Error>> {
    let output = Command::new(std::env::current_exe()?)
        .args(["--exact", PARENT_TEST, "--nocapture"])
        .env(child_mode::ENV, "not-an-arp-child")
        .output()?;
    assert!(!output.status.success(), "unknown child mode was accepted");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("unexpected namespace fixture child mode")
    );
    Ok(())
}

#[test]
fn owned_veth_carries_one_real_arp_probe_and_confirms_cleanup() -> Result<(), Box<dyn Error>> {
    // The fixture sets child mode only after it proves the private network
    if child_mode::selected(CHILD_MODE)? {
        return owned_namespace_child_performs_one_arp_probe();
    }
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/namespace.py");
    let output = Command::new("python3")
        .arg(script)
        .arg(std::env::current_exe()?)
        .arg(env!("CARGO_BIN_EXE_l2solver-active-helper"))
        .output()?;
    assert!(
        output.status.success(),
        "fixture failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains("request_captured=true cleanup_confirmed=true")
    );
    if std::env::var_os("L2_TEST_ACTIVE_CLI").is_some() {
        assert!(String::from_utf8_lossy(&output.stdout).contains("cli_verified=true"));
    }
    Ok(())
}

struct ArpEnv {
    selector: InterfaceSelector,
    info: InterfaceInfo,
    helper: std::path::PathBuf,
    mac: MacAddress,
}

impl ArpEnv {
    fn open(
        &self,
        target_octet: u8,
        timeout_ms: u64,
        max_packets: u32,
    ) -> Result<(ArpProbe, HelperLink, AtomicBool), Box<dyn Error>> {
        let limits = Limits::new(Duration::from_millis(timeout_ms), max_packets, 65_536)?;
        let probe = ArpProbe::new(
            self.mac,
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(192, 0, 2, target_octet),
            None,
            limits,
        )?;
        let cancelled = AtomicBool::new(false);
        let link = HelperLink::open(
            &self.helper,
            &self.selector,
            &self.info,
            &probe,
            Instant::now() + limits.timeout(),
            &cancelled,
        )?;
        Ok((probe, link, cancelled))
    }
}

fn wait_for_sync_file(
    name: &str,
    deadline: Instant,
    missing_msg: &str,
) -> Result<(), Box<dyn Error>> {
    let dir =
        std::env::var_os("L2_TEST_SYNC_DIR").ok_or("missing fixture synchronization directory")?;
    let path = Path::new(&dir).join(name);
    while !path.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(path.exists(), "{missing_msg}");
    Ok(())
}

fn owned_namespace_child_performs_one_arp_probe() -> Result<(), Box<dyn Error>> {
    child_mode::assert_owned()?;
    let selector = InterfaceSelector::new("l2src0")?;
    let info = discover(&selector)?;
    let env = ArpEnv {
        mac: MacAddress::new(info.mac())?,
        selector,
        info,
        helper: std::env::var_os("L2_TEST_ACTIVE_HELPER")
            .ok_or("missing helper")?
            .into(),
    };
    let (probe, mut link, cancelled) = env.open(2, 800, 256)?;
    let deadline = link.deadline();
    let report = probe.run_until(&mut link, &cancelled, deadline)?;
    assert_eq!(
        (
            report.summary().sent_packets(),
            report.summary().sent_bytes()
        ),
        (1, 60)
    );
    assert_eq!(
        report.status(),
        NeighborStatus::Observed,
        "report: {report:?}"
    );
    assert_eq!(
        report.summary().stop_reason(),
        StopReason::Deadline,
        "report: {report:?}"
    );
    assert!(
        report
            .observations()
            .iter()
            .any(|item| item.mac().bytes() == [2, 0, 0, 0, 0, 2])
    );
    assert_eq!(report.summary().capture_loss(), Some(0));
    assert_eq!(
        link.send(
            probe.frame(),
            Instant::now() + Duration::from_millis(200),
            &cancelled
        )
        .err()
        .map(|e| e.kind()),
        Some(std::io::ErrorKind::PermissionDenied)
    );
    link.close()?;

    quiet_probe(&env)?;
    capped_probe(&env)?;
    backlog_probe(&env)?;
    link_down_probe(&env)
}

fn quiet_probe(env: &ArpEnv) -> Result<(), Box<dyn Error>> {
    // No peer claims this target, so the shorter worker deadline is terminal
    let (quiet, mut link, cancelled) = env.open(3, 250, 256)?;
    // Delay the caller so the already-running worker limit expires first
    std::thread::sleep(Duration::from_millis(100));
    let report = quiet.run_until(
        &mut link,
        &cancelled,
        Instant::now() + quiet.limits().timeout(),
    )?;
    assert_eq!(
        (report.summary().sent_packets(), report.status()),
        (1, NeighborStatus::Inconclusive)
    );
    assert_eq!(
        report.summary().stop_reason(),
        StopReason::BackendDeadline,
        "report: {report:?}"
    );
    link.close()?;
    Ok(())
}

fn capped_probe(env: &ArpEnv) -> Result<(), Box<dyn Error>> {
    // The peer queues one admitted reply before the one-packet budget is used
    let (capped, mut link, cancelled) = env.open(2, 800, 1)?;
    let dir =
        std::env::var_os("L2_TEST_SYNC_DIR").ok_or("missing fixture synchronization directory")?;
    std::fs::write(Path::new(&dir).join("ready"), b"ready")?;
    wait_for_sync_file(
        "go",
        Instant::now() + Duration::from_secs(2),
        "independent peer did not inject the queued frame",
    )?;
    let deadline = link.deadline();
    let report = capped.run_until(&mut link, &cancelled, deadline)?;
    let usage = report
        .summary()
        .pre_send_usage()
        .ok_or("missing drain accounting")?;
    assert_eq!(
        (
            usage.packets(),
            usage.bytes(),
            report.summary().sent_packets()
        ),
        (1, 60, 0)
    );
    link.close()?;
    Ok(())
}

fn link_down_probe(env: &ArpEnv) -> Result<(), Box<dyn Error>> {
    let (probe, mut link, cancelled) = env.open(4, 800, 256)?;
    let deadline = link.deadline();
    let report = probe.run_until(&mut link, &cancelled, deadline)?;
    assert_eq!(report.summary().sent_packets(), 1);
    assert_eq!(
        report.summary().stop_reason(),
        StopReason::InterfaceDown,
        "report: {report:?}"
    );
    link.close()?;
    Ok(())
}

fn backlog_probe(env: &ArpEnv) -> Result<(), Box<dyn Error>> {
    let (probe, mut link, cancelled) = env.open(5, 800, 256)?;
    let deadline = link.deadline();
    link.send(probe.frame(), deadline, &cancelled)?;
    wait_for_sync_file(
        "backlog",
        deadline,
        "independent peer did not queue a frame",
    )?;
    assert_eq!(link.capture_backlog()?, Some(true));
    assert!(matches!(
        link.receive(deadline, &cancelled, 65_535)?,
        ReceiveEvent::Frame(_)
    ));
    assert_eq!(link.capture_backlog()?, Some(false));
    link.close()?;
    Ok(())
}
