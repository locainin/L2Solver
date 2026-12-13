use std::{
    error::Error,
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    time::{Duration, Instant},
};

use l2_canary::{UDP_WIRE_LEN, verify_udp};

use super::{
    DESTINATION, SOURCE, TrialPlan,
    capture::{Budget, PacketSelection},
    io::receive_udp,
};

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn fresh_markers() -> TestResult {
    let first = TrialPlan::new()?;
    let second = TrialPlan::new()?;
    assert_ne!(first.run, second.run);
    assert_eq!(first.baseline.source(), SOURCE);
    assert_eq!(first.probe.destination(), DESTINATION);
    assert_ne!(
        first.baseline.canary().nonce(),
        first.probe.canary().nonce()
    );
    assert!(first.baseline.canary().sequence() < first.probe.canary().sequence());
    assert_eq!(first.baseline_wire.len(), UDP_WIRE_LEN);
    assert_eq!(first.probe_wire.len(), UDP_WIRE_LEN);
    assert_eq!(
        verify_udp(&first.baseline_wire, &first.key)?.into_marker(),
        first.baseline
    );
    assert_eq!(
        verify_udp(&first.probe_wire, &first.key)?.into_marker(),
        first.probe
    );
    assert!(verify_udp(&first.probe_wire, &second.key).is_err());
    Ok(())
}

#[test]
fn packet_budget() -> TestResult {
    let mut budget = Budget::new(2, 6);
    budget.charge(3)?;
    budget.charge(3)?;
    assert!(budget.charge(1).is_err());
    let mut bytes = Budget::new(3, 5);
    bytes.charge(3)?;
    assert!(bytes.charge(3).is_err());
    Ok(())
}

#[test]
fn duplicate_packet() -> TestResult {
    let mut selection = PacketSelection::default();
    assert!(selection.packet().is_none());
    selection.record(b"one")?;
    assert_eq!(selection.packet(), Some(b"one".as_slice()));
    assert!(selection.record(b"two").is_err());
    Ok(())
}

#[test]
fn socket_receipt() -> TestResult {
    let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    receiver.set_nonblocking(true)?;
    let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let source = match sender.local_addr()? {
        SocketAddr::V4(address) => address,
        SocketAddr::V6(_) => return Err("IPv6 socket".into()),
    };
    let local = match receiver.local_addr()? {
        SocketAddr::V4(address) => address,
        SocketAddr::V6(_) => return Err("IPv6 socket".into()),
    };
    assert!(receive_udp(&receiver)?.is_none());
    sender.send_to(b"socket receipt", local)?;
    let deadline = Instant::now() + Duration::from_secs(1);
    let receipt = loop {
        if let Some(receipt) = receive_udp(&receiver)? {
            break receipt;
        }
        if Instant::now() >= deadline {
            return Err("socket receipt timed out".into());
        }
        std::thread::yield_now();
    };
    assert_eq!(receipt.source, source);
    assert_eq!(receipt.local, local);
    assert_eq!(receipt.payload, b"socket receipt");
    Ok(())
}

#[test]
fn oversized_datagram() -> TestResult {
    let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    receiver.set_nonblocking(true)?;
    let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    sender.send_to(&[0; UDP_WIRE_LEN + 1], receiver.local_addr()?)?;
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        match receive_udp(&receiver) {
            Err(error) => {
                assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
                break;
            }
            Ok(Some(_)) => return Err("oversized datagram was accepted".into()),
            Ok(None) if Instant::now() < deadline => std::thread::yield_now(),
            Ok(None) => return Err("oversized datagram timed out".into()),
        }
    }
    Ok(())
}

#[path = "trial_namespace.rs"]
mod namespace;

#[test]
fn udp_drop_counter() -> TestResult {
    let header = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode ref pointer drops\n";
    let row = "1: 020200C0:A02A 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 12345 2 0000000000000000 7\n";
    let table = format!("{header}{row}");
    assert_eq!(super::io::parse_udp_drops(table.as_bytes(), 12345)?, 7);
    assert!(super::io::parse_udp_drops(table.as_bytes(), 111).is_err());
    assert!(super::io::parse_udp_drops(format!("{table}{row}").as_bytes(), 12345).is_err());
    assert!(super::io::parse_udp_drops(format!("{header}bad row\n").as_bytes(), 12345).is_err());
    Ok(())
}
