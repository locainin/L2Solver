use super::{DirectLink, operation};
use crate::{
    ActiveAssessmentAcknowledgement, InterfaceSelector, discover,
    intent::{Intent, ListenKind},
    wire::{self, Reader, Writer},
};
use l2_active::{
    Limits,
    dhcp::{
        DhcpDiscoverLoadProbe, DhcpRogueServerProbe, DhcpServerFinalResponse, DhcpServerLease,
        DhcpServerScope,
    },
    discovery::{CdpLoadProbe, DiscoveryMonitor, DiscoveryProtocol},
};
use l2_onpath::MacAddress;
use std::{
    error::Error,
    io,
    path::Path,
    process::Command,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use crate::child_mode;

const PARENT_TEST: &str =
    "worker::operation_tests::owned_veth_worker_checks_raw_operation_boundaries";

#[test]
fn owned_veth_worker_checks_raw_operation_boundaries() -> Result<(), Box<dyn Error>> {
    if child_mode::selected(PARENT_TEST)? {
        return owned_namespace_child_checks_raw_operations();
    }
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/listen/namespace.py");
    let output = Command::new("python3")
        .arg(fixture)
        .arg("--")
        .arg(std::env::current_exe()?)
        .env(child_mode::ENV, PARENT_TEST)
        .args(["--exact", PARENT_TEST])
        .output()?;
    assert!(
        output.status.success(),
        "fixture failed: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("lldp_sent=3 cdp_sent=1 cleanup=true")
    );
    Ok(())
}

fn owned_namespace_child_checks_raw_operations() -> Result<(), Box<dyn Error>> {
    child_mode::assert_owned()?;
    let selector = InterfaceSelector::new(&std::env::var("L2_TEST_DISCOVERY_INTERFACE")?)?;
    let assigned = Command::new("ip")
        .args(["address", "add", "192.0.2.1/24", "dev", selector.name()])
        .status()?;
    assert!(
        assigned.success(),
        "could not assign private DHCP test address"
    );
    let info = discover(&selector)?;
    let limits = Limits::new(Duration::from_secs(3), 128, 65_536)?;
    let deadline = Instant::now() + limits.timeout();
    let cancelled = AtomicBool::new(false);
    check_indexed_send_request(&selector, &info, limits, deadline, &cancelled)?;
    check_dhcp_open_round_trips(&selector, &info, limits, deadline, &cancelled)?;
    let intent = Intent::listen(MacAddress::new(info.mac())?, limits, ListenKind::Discovery);
    let mut link = DirectLink::open(&selector, info.identity(), info.vlan(), intent, deadline)?;
    let worker_bound = link.deadline_bound();
    let mut request = Writer::new(wire::RECEIVE);
    request.u64(0);
    request.u32(65_536);
    let expired = request.finish();

    // Unknown operations and malformed records cannot reach the capture socket
    assert_eq!(
        dispatch(&mut link, &cancelled, &[0xfe])
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    let mut truncated = Writer::new(wire::RECEIVE);
    truncated.u64(0);
    assert_eq!(
        dispatch(&mut link, &cancelled, &truncated.finish())
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    let mut trailing = expired.clone();
    trailing.push(1);
    assert_eq!(
        dispatch(&mut link, &cancelled, &trailing)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidData)
    );

    signal_fixture("L2_TEST_DISCOVERY_READY", b"ready")?;
    let sent = std::env::var_os("L2_TEST_DISCOVERY_SENT").ok_or("missing sent path")?;
    while !Path::new(&sent).exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(Path::new(&sent).exists(), "fixture frames were not sent");
    assert!(
        !link.deadline_elapsed(),
        "worker deadline elapsed before test"
    );
    // An expired request is local to that request while the worker remains live
    assert_eq!(dispatch(&mut link, &cancelled, &expired)?, [wire::TIMEOUT]);

    let report = DiscoveryMonitor::new(limits).run_until(&mut link, &cancelled, deadline)?;
    assert_eq!(report.summary().sent_packets(), 0);
    assert_eq!(report.observations().len(), 4);
    assert!(
        report
            .observations()
            .iter()
            .any(|item| item.protocol() == DiscoveryProtocol::Lldp)
    );
    assert!(
        report
            .observations()
            .iter()
            .any(|item| item.protocol() == DiscoveryProtocol::Cdp)
    );
    check_expired_requests(&mut link, &cancelled, &expired, worker_bound)?;
    drop(link);
    signal_fixture("L2_TEST_DISCOVERY_OBSERVED", b"observed")?;
    Ok(())
}

fn check_dhcp_open_round_trips(
    selector: &InterfaceSelector,
    info: &crate::InterfaceInfo,
    limits: Limits,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> Result<(), Box<dyn Error>> {
    let source = MacAddress::new(info.mac())?;
    let acknowledgement = ActiveAssessmentAcknowledgement::new(true, true)?;
    let transaction_seed = std::num::NonZeroU32::new(0x1234_5678).ok_or("zero transaction")?;
    let load = DhcpDiscoverLoadProbe::new(source, transaction_seed, 3, limits)?;
    let load_intent = Intent::dhcp_discover_load(&load, acknowledgement)?;
    let encoded = crate::deadline::encode_deadline(deadline, limits.timeout())?;
    let record = crate::client::open_record(selector, info, &load_intent, encoded)?;
    let (mut load_link, _) = super::open_request(&record)?;
    assert_eq!(load_link.request_tag(), 36);
    for (attempt, frame) in load.frames().iter().enumerate() {
        let attempt = u8::try_from(attempt)?;
        assert_eq!(load_link.next_request_frame(attempt)?, frame.as_slice());
        let mut send_request = Writer::new(wire::SEND);
        send_request.u8(attempt);
        send_request.u64(crate::deadline::encode_deadline(
            deadline,
            limits.timeout(),
        )?);
        assert_eq!(
            dispatch(&mut load_link, cancelled, &send_request.finish())?,
            [wire::OK]
        );
        if usize::from(attempt) + 1 < load.frames().len() {
            std::thread::sleep(l2_active::dhcp::DHCP_DISCOVER_LOAD_INTERVAL);
        }
    }
    drop(load_link);

    let scope = DhcpServerScope::new(
        source,
        "192.0.2.1".parse()?,
        MacAddress::new([2, 0, 0, 0, 0, 2])?,
        transaction_seed,
    )?;
    let lease = DhcpServerLease::new(
        "192.0.2.50".parse()?,
        "255.255.255.0".parse()?,
        "192.0.2.1".parse()?,
        "192.0.2.53".parse()?,
        3_600,
        1_800,
        "assessment.test",
    )?;
    let server = DhcpRogueServerProbe::new(scope, lease, DhcpServerFinalResponse::Ack, limits)?;
    let server_intent = Intent::dhcp_rogue_server(&server, acknowledgement)?;
    let record = crate::client::open_record(selector, info, &server_intent, encoded)?;
    let (mut server_link, _) = super::open_request(&record)?;
    assert_eq!(server_link.request_tag(), 37);
    for (attempt, frame) in [server.offer_frame(), server.ack_frame()]
        .into_iter()
        .enumerate()
    {
        let attempt = u8::try_from(attempt)?;
        assert_eq!(server_link.next_request_frame(attempt)?, frame);
        let mut send_request = Writer::new(wire::SEND);
        send_request.u8(attempt);
        send_request.u64(crate::deadline::encode_deadline(
            deadline,
            limits.timeout(),
        )?);
        assert_eq!(
            dispatch(&mut server_link, cancelled, &send_request.finish())?,
            [wire::OK]
        );
    }
    Ok(())
}

fn check_indexed_send_request(
    selector: &InterfaceSelector,
    info: &crate::InterfaceInfo,
    limits: Limits,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> Result<(), Box<dyn Error>> {
    let source = MacAddress::new(info.mac())?;
    let probe = CdpLoadProbe::new(source, b"audit", b"Test0", 2, limits)?;
    let intent = Intent::cdp_load_probe(&probe)?;
    let mut link = DirectLink::open(selector, info.identity(), info.vlan(), intent, deadline)?;
    let mut out_of_order = Writer::new(wire::SEND);
    out_of_order.u8(1);
    out_of_order.u64(crate::deadline::encode_deadline(
        deadline,
        limits.timeout(),
    )?);
    assert_eq!(
        dispatch(&mut link, cancelled, &out_of_order.finish())
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::PermissionDenied)
    );
    Ok(())
}

fn check_expired_requests(
    link: &mut DirectLink,
    cancelled: &AtomicBool,
    expired: &[u8],
    worker_bound: u64,
) -> Result<(), Box<dyn Error>> {
    // An earlier expired slice remains a slice timeout after the worker expires
    assert!(link.deadline_elapsed());
    assert_eq!(dispatch(link, cancelled, expired)?, [wire::TIMEOUT]);
    std::thread::sleep(Duration::from_millis(2));
    let mut later = Writer::new(wire::RECEIVE);
    later.u64(
        worker_bound
            .checked_add(1)
            .ok_or("invalid worker deadline")?,
    );
    later.u32(65_536);
    assert_eq!(
        dispatch(link, cancelled, &later.finish())?,
        [wire::FINAL_TIMEOUT]
    );
    Ok(())
}

fn signal_fixture(variable: &str, marker: &[u8]) -> io::Result<()> {
    let path = std::env::var_os(variable)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing fixture signal path"))?;
    std::fs::write(path, marker)
}

fn dispatch(link: &mut DirectLink, cancelled: &AtomicBool, record: &[u8]) -> io::Result<Vec<u8>> {
    let mut reader = Reader::new(record);
    let opcode = reader.u8()?;
    operation(opcode, reader, link, cancelled)
}
