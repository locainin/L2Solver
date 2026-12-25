//! Wire-level and session tests for `l2-canary` probes and monitors

use crate::support;

use std::{
    error::Error,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_active::{
    Limits, ReceiveEvent,
    canary::{BROADCAST_MAC, CanaryEncapsulation, CanaryMonitor, CanaryTx},
};
use l2_canary::{AgentId, AgentKey, Canary, CanaryIdentity, RunId, SessionKey};
use l2_core::MacAddress;

fn limits() -> Result<Limits, Box<dyn Error>> {
    Ok(Limits::new(Duration::from_secs(2), 64, 65_536)?)
}

fn local_mac() -> Result<MacAddress, Box<dyn Error>> {
    Ok(MacAddress::new([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])?)
}

fn peer_mac() -> Result<MacAddress, Box<dyn Error>> {
    Ok(MacAddress::new([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee])?)
}

#[test]
fn canary_verifies_authentic_frame_and_rejects_tampered_tag() -> Result<(), Box<dyn Error>> {
    let run_id = RunId::from_recorded([0x11; 16])?;
    let src_agent = AgentId::new([0x22; 16])?;
    let dst_agent = AgentId::new([0x33; 16])?;
    let identity = CanaryIdentity::new(run_id, src_agent, dst_agent)?;
    let canary = Canary::new(identity, 1, [0x44; 16])?;
    let agent_key = AgentKey::new(src_agent, &[0x55; 32])?;
    let session_key = SessionKey::derive(&agent_key, &identity)?;

    let tx = CanaryTx::new(
        local_mac()?,
        BROADCAST_MAC,
        &canary,
        &session_key,
        limits()?,
    )?;
    let monitor = CanaryMonitor::new(peer_mac()?, &canary, limits()?);

    let mut tx_link = support::Link::new(Vec::new(), None)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let tx_summary = tx.send_until(&mut tx_link, &AtomicBool::new(false), deadline)?;
    assert_eq!(tx_summary.sent_bytes(), u64::try_from(tx.frame().len())?);
    assert_eq!(tx_link.sent.len(), 1);

    let authentic_wire = tx.frame().to_vec();
    let mut tampered_wire = authentic_wire.clone();
    if let Some(last) = tampered_wire.last_mut() {
        *last ^= 0xff;
    }

    let mut rx_link = support::Link::new(Vec::new(), None)?;
    let id = rx_link.source;
    rx_link
        .events
        .push_back(ReceiveEvent::Frame(support::captured(
            tampered_wire.clone(),
            Some(id),
            u32::try_from(tampered_wire.len())?,
        )?));
    rx_link
        .events
        .push_back(ReceiveEvent::Frame(support::captured(
            authentic_wire.clone(),
            Some(id),
            u32::try_from(authentic_wire.len())?,
        )?));
    rx_link.events.push_back(ReceiveEvent::TimedOut);

    let report = monitor.collect_until(
        &mut rx_link,
        &session_key,
        &AtomicBool::new(false),
        deadline,
    )?;
    assert!(report.arrived());
    assert_eq!(report.invalid_canary_frames(), 1);
    assert_eq!(report.observations().len(), 1);
    assert_eq!(
        report
            .observations()
            .first()
            .ok_or("missing canary")?
            .source_mac(),
        local_mac()?
    );
    Ok(())
}

#[test]
fn double_tagged_canary_encodes_exact_vlan_stack() -> Result<(), Box<dyn Error>> {
    let run_id = RunId::from_recorded([0x11; 16])?;
    let src_agent = AgentId::new([0x22; 16])?;
    let dst_agent = AgentId::new([0x33; 16])?;
    let identity = CanaryIdentity::new(run_id, src_agent, dst_agent)?;
    let canary = Canary::new(identity, 1, [0x44; 16])?;
    let agent_key = AgentKey::new(src_agent, &[0x55; 32])?;
    let session_key = SessionKey::derive(&agent_key, &identity)?;

    let tx = CanaryTx::new_double_tagged(
        local_mac()?,
        BROADCAST_MAC,
        10,
        20,
        &canary,
        &session_key,
        limits()?,
    )?;
    assert_eq!(
        tx.encapsulation(),
        CanaryEncapsulation::DoubleTagged {
            outer_vlan: 10,
            inner_vlan: 20,
        }
    );
    let decoded = l2_core::decode(tx.frame())?;
    let outer = decoded.vlan_tags.first().ok_or("missing outer VLAN")?;
    let inner = decoded.vlan_tags.get(1).ok_or("missing inner VLAN")?;
    assert_eq!(decoded.vlan_tags.len(), 2);
    assert_eq!((outer.tpid, outer.tci), (l2_core::TPID_8021Q, 10));
    assert_eq!((inner.tpid, inner.tci), (l2_core::TPID_8021Q, 20));
    assert_eq!(
        decoded.field,
        l2_core::FrameField::EtherType(l2_canary::ETHER_TYPE)
    );
    assert_eq!(decoded.payload.len(), l2_canary::WIRE_LEN);

    let monitor = CanaryMonitor::new_double_tagged(peer_mac()?, &canary, 10, 20, limits()?)?;
    let mut rx_link = support::Link::new(Vec::new(), None)?;
    let interface = rx_link.source;
    rx_link
        .events
        .push_back(ReceiveEvent::Frame(support::captured(
            tx.frame().to_vec(),
            Some(interface),
            u32::try_from(tx.frame().len())?,
        )?));
    rx_link.events.push_back(ReceiveEvent::TimedOut);
    let report = monitor.collect_until(
        &mut rx_link,
        &session_key,
        &AtomicBool::new(false),
        Instant::now() + Duration::from_secs(2),
    )?;
    assert!(report.arrived());
    Ok(())
}

#[test]
fn single_tagged_canary_encodes_and_verifies_exact_vlan() -> Result<(), Box<dyn Error>> {
    let run_id = RunId::from_recorded([0x61; 16])?;
    let src_agent = AgentId::new([0x62; 16])?;
    let dst_agent = AgentId::new([0x63; 16])?;
    let identity = CanaryIdentity::new(run_id, src_agent, dst_agent)?;
    let canary = Canary::new(identity, 9, [0x64; 16])?;
    let agent_key = AgentKey::new(src_agent, &[0x65; 32])?;
    let session_key = SessionKey::derive(&agent_key, &identity)?;

    let tx = CanaryTx::new_single_tagged(
        local_mac()?,
        BROADCAST_MAC,
        37,
        &canary,
        &session_key,
        limits()?,
    )?;
    assert_eq!(
        tx.encapsulation(),
        CanaryEncapsulation::SingleTagged { vlan: 37 }
    );
    let decoded = l2_core::decode(tx.frame())?;
    assert_eq!(decoded.vlan_tags.len(), 1);
    assert_eq!(
        decoded.vlan_tags.first().map(|tag| (tag.tpid, tag.tci)),
        Some((l2_core::TPID_8021Q, 37))
    );
    assert_eq!(
        decoded.field,
        l2_core::FrameField::EtherType(l2_canary::ETHER_TYPE)
    );

    let monitor = CanaryMonitor::new_single_tagged(peer_mac()?, &canary, 37, limits()?)?;
    let mut rx_link = support::Link::new(Vec::new(), None)?;
    let interface = rx_link.source;
    rx_link
        .events
        .push_back(ReceiveEvent::Frame(support::captured(
            tx.frame().to_vec(),
            Some(interface),
            u32::try_from(tx.frame().len())?,
        )?));
    rx_link.events.push_back(ReceiveEvent::TimedOut);
    let report = monitor.collect_until(
        &mut rx_link,
        &session_key,
        &AtomicBool::new(false),
        Instant::now() + Duration::from_secs(2),
    )?;
    assert!(report.arrived());
    Ok(())
}

#[test]
fn single_tagged_canary_rejects_reserved_vlan_ids() -> Result<(), Box<dyn Error>> {
    let run_id = RunId::from_recorded([0x71; 16])?;
    let src_agent = AgentId::new([0x72; 16])?;
    let dst_agent = AgentId::new([0x73; 16])?;
    let identity = CanaryIdentity::new(run_id, src_agent, dst_agent)?;
    let canary = Canary::new(identity, 1, [0x74; 16])?;
    let agent_key = AgentKey::new(src_agent, &[0x75; 32])?;
    let session_key = SessionKey::derive(&agent_key, &identity)?;
    for vlan in [0, 4095] {
        assert!(
            CanaryTx::new_single_tagged(
                local_mac()?,
                BROADCAST_MAC,
                vlan,
                &canary,
                &session_key,
                limits()?,
            )
            .is_err()
        );
        assert!(CanaryMonitor::new_single_tagged(peer_mac()?, &canary, vlan, limits()?).is_err());
    }
    Ok(())
}

#[test]
fn double_tagged_canary_rejects_reserved_or_equal_vlan_ids() -> Result<(), Box<dyn Error>> {
    let run_id = RunId::from_recorded([0x11; 16])?;
    let src_agent = AgentId::new([0x22; 16])?;
    let dst_agent = AgentId::new([0x33; 16])?;
    let identity = CanaryIdentity::new(run_id, src_agent, dst_agent)?;
    let canary = Canary::new(identity, 1, [0x44; 16])?;
    let agent_key = AgentKey::new(src_agent, &[0x55; 32])?;
    let session_key = SessionKey::derive(&agent_key, &identity)?;
    for (outer, inner) in [(0, 20), (10, 0), (4095, 20), (10, 4095), (20, 20)] {
        assert!(
            CanaryTx::new_double_tagged(
                local_mac()?,
                BROADCAST_MAC,
                outer,
                inner,
                &canary,
                &session_key,
                limits()?,
            )
            .is_err()
        );
    }
    Ok(())
}

#[test]
fn canary_send_failure_still_accounts_for_pre_send_draining() -> Result<(), Box<dyn Error>> {
    let run_id = RunId::from_recorded([0x11; 16])?;
    let src_agent = AgentId::new([0x22; 16])?;
    let dst_agent = AgentId::new([0x33; 16])?;
    let identity = CanaryIdentity::new(run_id, src_agent, dst_agent)?;
    let canary = Canary::new(identity, 1, [0x44; 16])?;
    let agent_key = AgentKey::new(src_agent, &[0x55; 32])?;
    let session_key = SessionKey::derive(&agent_key, &identity)?;
    let tx = CanaryTx::new(
        local_mac()?,
        BROADCAST_MAC,
        &canary,
        &session_key,
        limits()?,
    )?;

    let mut failing_link = support::Link::new(Vec::new(), None)?;
    failing_link.send_error = Some(std::io::ErrorKind::Other);
    failing_link.pre_send = Some(l2_active::PreSendUsage::new(3, 256));
    let summary = tx.send_until(
        &mut failing_link,
        &AtomicBool::new(false),
        Instant::now() + Duration::from_secs(2),
    )?;
    assert_eq!(summary.stop_reason(), l2_active::StopReason::TransportError);
    assert_eq!(summary.total_received_packets(), Some(3));
    assert_eq!(summary.total_received_bytes(), Some(256));
    Ok(())
}

fn fresh_nonce(tag: u64) -> [u8; l2_canary::NONCE_LEN] {
    use std::{collections::hash_map::RandomState, hash::BuildHasher};
    let state = RandomState::new();
    let hi = state.hash_one(tag);
    let lo = state.hash_one(tag ^ u64::MAX);
    ((u128::from(hi) << 64) | u128::from(lo)).to_be_bytes()
}

#[test]
fn canary_monitor_edge_cases() -> Result<(), Box<dyn Error>> {
    use l2_active::canary::CanaryPlanError;

    let run_id = RunId::from_recorded([0x81; 16])?;
    let src_agent = AgentId::new([0x82; 16])?;
    let dst_agent = AgentId::new([0x83; 16])?;
    let identity = CanaryIdentity::new(run_id, src_agent, dst_agent)?;
    let nonce = fresh_nonce(1);
    let c1 = Canary::new(identity, 1, nonce)?;
    let c2 = Canary::new(identity, 2, nonce)?;
    let session_key = SessionKey::derive(&AgentKey::new(src_agent, &[0x85; 32])?, &identity)?;

    assert!(matches!(
        CanaryTx::new(
            local_mac()?,
            [0x03, 0, 0, 0, 0, 1],
            &c1,
            &session_key,
            limits()?
        ),
        Err(CanaryPlanError::InvalidDestination)
    ));
    let double_tx = CanaryTx::new_double_tagged(
        local_mac()?,
        BROADCAST_MAC,
        10,
        20,
        &c1,
        &session_key,
        limits()?,
    )?;
    // Reconstruct from payload
    let rebuilt = CanaryTx::from_double_tagged_payload(
        local_mac()?,
        BROADCAST_MAC,
        10,
        20,
        *double_tx.payload(),
        limits()?,
    )?;
    assert_eq!(rebuilt.frame(), double_tx.frame());

    // Double-tag monitor rejects wrong VLAN (30), counts valid-HMAC wrong-sequence c2 as invalid,
    // and accepts inner-only egress (outer tag popped) for c1
    let wrong_vlan = CanaryTx::new_single_tagged(
        local_mac()?,
        BROADCAST_MAC,
        30,
        &c1,
        &session_key,
        limits()?,
    )?;
    let wrong_seq = CanaryTx::new(local_mac()?, BROADCAST_MAC, &c2, &session_key, limits()?)?;
    let inner_only = CanaryTx::new_single_tagged(
        local_mac()?,
        BROADCAST_MAC,
        20,
        &c1,
        &session_key,
        limits()?,
    )?;

    let monitor = CanaryMonitor::new_double_tagged(peer_mac()?, &c1, 10, 20, limits()?)?;
    let mut rx_link = support::Link::new(Vec::new(), None)?;
    let id = rx_link.source;
    for frame in [wrong_vlan.frame(), wrong_seq.frame(), inner_only.frame()] {
        let len = u32::try_from(frame.len())?;
        rx_link
            .events
            .push_back(ReceiveEvent::Frame(support::captured(
                frame.to_vec(),
                Some(id),
                len,
            )?));
    }
    let report = monitor.collect_until(
        &mut rx_link,
        &session_key,
        &AtomicBool::new(false),
        Instant::now() + Duration::from_secs(2),
    )?;
    assert!(report.arrived());
    assert_eq!(report.unmatched_packets(), 1);
    assert_eq!(report.invalid_canary_frames(), 1);
    Ok(())
}
