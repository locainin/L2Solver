use std::{error::Error, net::Ipv4Addr, time::Duration};

use l2_active::{ArpProbe, Limits, validate_ipv4_target};
use l2_onpath::MacAddress;

use super::fixture::{LOCAL_IP, LOCAL_MAC, TARGET_IP, probe};

#[test]
fn one_untagged_arp_request_contains_the_selected_source_and_target() -> Result<(), Box<dyn Error>>
{
    let probe = probe(None, 10, 1024)?;
    let frame = l2_core::decode(probe.frame())?;
    let arp = l2_discovery::arp_packet(&frame).ok_or("missing ARP packet")?;
    assert_eq!(frame.destination, [0xff; 6]);
    assert_eq!(frame.source, LOCAL_MAC);
    assert_eq!(probe.frame().len(), 60);
    assert_eq!(arp.operation, 1);
    assert_eq!(arp.sender_mac, LOCAL_MAC);
    assert_eq!(arp.sender_ip, LOCAL_IP.octets());
    assert_eq!(arp.target_mac, [0; 6]);
    assert_eq!(arp.target_ip, TARGET_IP.octets());
    Ok(())
}

#[test]
fn invalid_target_and_insufficient_resource_limits_are_rejected() -> Result<(), Box<dyn Error>> {
    for address in [
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::BROADCAST,
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::new(224, 0, 0, 1),
    ] {
        assert!(validate_ipv4_target(address).is_err());
    }
    assert!(Limits::new(Duration::ZERO, 1, 60).is_err());
    assert!(Limits::new(Duration::from_secs(1), 0, 60).is_err());
    assert!(Limits::new(Duration::from_secs(1), 1, 0).is_err());
    let limits = Limits::new(Duration::from_secs(1), 1, 60)?;
    assert!(
        ArpProbe::new(
            MacAddress::new(LOCAL_MAC)?,
            LOCAL_IP,
            LOCAL_IP,
            None,
            limits
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn limits_ceilings_and_presend_consistency_bounds() -> Result<(), Box<dyn Error>> {
    use l2_active::{
        MAX_RECEIVED_BYTES, MAX_RECEIVED_PACKETS, MAX_TIMEOUT, PlanError, PreSendUsage,
    };

    let min = Limits::new(Duration::from_millis(1), 1, 1)?;
    assert_eq!(
        (
            min.timeout(),
            min.max_received_packets(),
            min.max_received_bytes()
        ),
        (Duration::from_millis(1), 1, 1)
    );
    let max = Limits::new(MAX_TIMEOUT, MAX_RECEIVED_PACKETS, MAX_RECEIVED_BYTES)?;
    assert_eq!(
        (
            max.timeout(),
            max.max_received_packets(),
            max.max_received_bytes()
        ),
        (MAX_TIMEOUT, MAX_RECEIVED_PACKETS, MAX_RECEIVED_BYTES)
    );

    assert!(matches!(
        Limits::new(Duration::from_nanos(999_999), 1, 1),
        Err(PlanError::InvalidTimeout)
    ));
    assert!(matches!(
        Limits::new(MAX_TIMEOUT + Duration::from_nanos(1), 1, 1),
        Err(PlanError::InvalidTimeout)
    ));
    assert!(matches!(
        Limits::new(Duration::from_millis(1), MAX_RECEIVED_PACKETS + 1, 1),
        Err(PlanError::InvalidPacketLimit)
    ));
    assert!(matches!(
        Limits::new(Duration::from_millis(1), 1, MAX_RECEIVED_BYTES + 1),
        Err(PlanError::InvalidByteLimit)
    ));

    let max_frame = l2_capture::MAX_FRAME_LENGTH as u64;
    assert!(PreSendUsage::new(0, 0).is_consistent());
    assert!(!PreSendUsage::new(0, 1).is_consistent());
    assert!(PreSendUsage::new(2, 2 * max_frame).is_consistent());
    assert!(!PreSendUsage::new(2, 2 * max_frame + 1).is_consistent());
    Ok(())
}

#[test]
fn extended_capabilities_and_core_error_display() {
    use l2_active::{EXTENDED_CAPABILITIES, PlanError, RunError};

    assert_eq!(EXTENDED_CAPABILITIES.len(), 24);
    assert!(
        EXTENDED_CAPABILITIES
            .windows(2)
            .all(|pair| matches!(pair, [left, right] if left < right))
    );
    for (error, needle) in [
        (PlanError::InvalidAddress, "IPv4"),
        (PlanError::SameAddress, "source"),
        (PlanError::InvalidTimeout, "timeout"),
        (PlanError::InvalidPacketLimit, "packet"),
        (PlanError::InvalidByteLimit, "byte"),
    ] {
        assert!(error.to_string().contains(needle));
        assert!(error.source().is_none());
    }
    let encode = PlanError::Encode(l2_core::EncodeError::BufferTooShort {
        needed: 60,
        available: 10,
    });
    assert!(encode.to_string().contains("encode"));
    assert!(encode.source().is_some());
    assert!(RunError::Allocation.to_string().contains("storage"));
    assert!(RunError::DeadlineOverflow.to_string().contains("deadline"));
}
