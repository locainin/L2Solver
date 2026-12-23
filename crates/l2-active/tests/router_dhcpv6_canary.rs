//! Wire-level and session tests for IPv6 Router Discovery, `DHCPv6`, and `l2-canary`

#[path = "support/mod.rs"]
mod support;

use std::{
    error::Error,
    net::Ipv6Addr,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_active::{
    Limits, ReceiveEvent,
    canary::{BROADCAST_MAC, CanaryEncapsulation, CanaryMonitor, CanaryTx},
    dhcpv6::{Dhcpv6PlanError, Dhcpv6Probe, Dhcpv6Status},
    router::{RouterPlanError, RouterPreference, RouterProbe, RouterStatus},
};
use l2_canary::{AgentId, AgentKey, Canary, CanaryIdentity, RunId, SessionKey};
use l2_core::{EthernetFrame, FrameField};
use l2_onpath::MacAddress;
use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{Icmpv6Packet, IpAddress, IpProtocol, Ipv6Packet, Ipv6Repr, UdpPacket, UdpRepr},
};

fn write_at(buf: &mut [u8], offset: usize, src: &[u8]) -> Result<(), Box<dyn Error>> {
    buf.get_mut(offset..offset + src.len())
        .ok_or("buffer slice out of range")?
        .copy_from_slice(src);
    Ok(())
}

fn limits() -> Result<Limits, Box<dyn Error>> {
    Ok(Limits::new(Duration::from_secs(2), 64, 65_536)?)
}

fn local_mac() -> Result<MacAddress, Box<dyn Error>> {
    Ok(MacAddress::new([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])?)
}

fn peer_mac() -> Result<MacAddress, Box<dyn Error>> {
    Ok(MacAddress::new([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee])?)
}

fn build_ra_frame(
    eth_src: [u8; 6],
    eth_dst: [u8; 6],
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    hop_limit: u8,
    sllao_mac: [u8; 6],
) -> Result<Vec<u8>, Box<dyn Error>> {
    // RA header (16) + SLLAO (8) + Prefix Info (32) + RDNSS (24) = 80 bytes
    let mut icmp = vec![0_u8; 80];
    // Type 134, Code 0, Cur Hop Limit 64, M=1 O=1 Prf=01 (High), Lifetime 1800s
    write_at(&mut icmp, 0, &[134, 0, 0, 0, 64, 0xc8])?;
    write_at(&mut icmp, 6, &1800_u16.to_be_bytes())?;
    // Option 1: Source Link-Layer Address (8 bytes)
    write_at(&mut icmp, 16, &[1, 1])?;
    write_at(&mut icmp, 18, &sllao_mac)?;
    // Option 3: Prefix Information (32 bytes)
    write_at(&mut icmp, 24, &[3, 4, 64, 0xc0])?;
    write_at(&mut icmp, 28, &86_400_u32.to_be_bytes())?;
    write_at(&mut icmp, 32, &14_400_u32.to_be_bytes())?;
    write_at(
        &mut icmp,
        40,
        &Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0).octets(),
    )?;
    // Option 25: RDNSS (24 bytes: 8 header + 16 addr)
    write_at(&mut icmp, 56, &[25, 3])?;
    write_at(&mut icmp, 60, &3600_u32.to_be_bytes())?;
    write_at(
        &mut icmp,
        64,
        &Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x53).octets(),
    )?;

    let mut icmp_pkt = Icmpv6Packet::new_unchecked(&mut icmp);
    icmp_pkt.fill_checksum(&src_ip, &dst_ip);

    let mut ipv6_buf = vec![0_u8; 40 + icmp.len()];
    let ipv6_repr = Ipv6Repr {
        src_addr: src_ip,
        dst_addr: dst_ip,
        next_header: IpProtocol::Icmpv6,
        payload_len: icmp.len(),
        hop_limit,
    };
    let mut ipv6_pkt = Ipv6Packet::new_unchecked(&mut ipv6_buf);
    ipv6_repr.emit(&mut ipv6_pkt);
    ipv6_pkt.payload_mut().copy_from_slice(&icmp);

    let eth = EthernetFrame {
        destination: eth_dst,
        source: eth_src,
        vlan_tags: Vec::new(),
        field: FrameField::EtherType(0x86dd),
        payload: &ipv6_buf,
        padding: &[],
    };
    let mut wire = vec![0_u8; 14 + ipv6_buf.len()];
    l2_core::encode(&eth, &mut wire)?;
    Ok(wire)
}

fn build_dhcpv6_advertise_frame(
    server_mac: [u8; 6],
    client_mac: [u8; 6],
    server_ip: Ipv6Addr,
    client_ip: Ipv6Addr,
    xid: [u8; 3],
    client_duid_mac: [u8; 6],
) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut body = Vec::new();
    body.push(2); // Advertise
    body.extend_from_slice(&xid);
    // Option 1: Client ID (DUID-LL)
    body.extend_from_slice(&1_u16.to_be_bytes());
    body.extend_from_slice(&10_u16.to_be_bytes());
    body.extend_from_slice(&[0x00, 0x03, 0x00, 0x01]);
    body.extend_from_slice(&client_duid_mac);
    // Option 2: Server ID
    body.extend_from_slice(&2_u16.to_be_bytes());
    body.extend_from_slice(&10_u16.to_be_bytes());
    body.extend_from_slice(&[0x00, 0x03, 0x00, 0x01]);
    body.extend_from_slice(&server_mac);
    // Option 7: Preference = 255
    body.extend_from_slice(&7_u16.to_be_bytes());
    body.extend_from_slice(&1_u16.to_be_bytes());
    body.push(255);
    // Option 23: DNS recursive name server
    body.extend_from_slice(&23_u16.to_be_bytes());
    body.extend_from_slice(&16_u16.to_be_bytes());
    body.extend_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x53).octets());

    let mut ipv6_buf = vec![0_u8; 40 + 8 + body.len()];
    let ipv6_repr = Ipv6Repr {
        src_addr: server_ip,
        dst_addr: client_ip,
        next_header: IpProtocol::Udp,
        payload_len: 8 + body.len(),
        hop_limit: 64,
    };
    let mut ipv6_pkt = Ipv6Packet::new_unchecked(&mut ipv6_buf);
    ipv6_repr.emit(&mut ipv6_pkt);
    let mut udp_pkt = UdpPacket::new_unchecked(ipv6_pkt.payload_mut());
    UdpRepr {
        src_port: 547,
        dst_port: 546,
    }
    .emit(
        &mut udp_pkt,
        &IpAddress::Ipv6(server_ip),
        &IpAddress::Ipv6(client_ip),
        body.len(),
        |dst| dst.copy_from_slice(&body),
        &ChecksumCapabilities::default(),
    );

    let eth = EthernetFrame {
        destination: client_mac,
        source: server_mac,
        vlan_tags: Vec::new(),
        field: FrameField::EtherType(0x86dd),
        payload: &ipv6_buf,
        padding: &[],
    };
    let mut wire = vec![0_u8; 14 + ipv6_buf.len()];
    l2_core::encode(&eth, &mut wire)?;
    Ok(wire)
}

#[test]
fn router_probe_rejects_global_source() -> Result<(), Box<dyn Error>> {
    let err = RouterProbe::new(
        local_mac()?,
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
        None,
        limits()?,
    );
    assert!(matches!(err, Err(RouterPlanError::InvalidSource)));
    Ok(())
}

#[test]
fn router_probe_encodes_rs_and_flags_unexpected_or_mismatched_ra() -> Result<(), Box<dyn Error>> {
    let source_ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let router_ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0xfe);
    let expected_router = MacAddress::new([0x02, 0x01, 0x02, 0x03, 0x04, 0x05])?;
    let probe = RouterProbe::new(
        local_mac()?,
        source_ip,
        Some(vec![expected_router]),
        limits()?,
    )?;

    // Verify encoded RS targets all-routers multicast with hop limit 255
    let eth = l2_core::decode(probe.frame())?;
    assert_eq!(eth.destination, [0x33, 0x33, 0x00, 0x00, 0x00, 0x02]);
    let ip = Ipv6Packet::new_checked(eth.payload)?;
    assert_eq!(ip.hop_limit(), 255);
    assert_eq!(ip.dst_addr(), Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2));

    let ra_wire = build_ra_frame(
        peer_mac()?.bytes(),
        [0x33, 0x33, 0x00, 0x00, 0x00, 0x01],
        router_ip,
        Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1),
        255,
        peer_mac()?.bytes(),
    )?;
    // Also enqueue an invalid RA with hop_limit=64 which RFC 4861 requires discarding
    let bad_hop_ra = build_ra_frame(
        peer_mac()?.bytes(),
        local_mac()?.bytes(),
        router_ip,
        source_ip,
        64,
        peer_mac()?.bytes(),
    )?;

    let mut link = support::Link::new(Vec::new(), None)?;
    let id = link.source;
    link.events.push_back(ReceiveEvent::Frame(support::captured(
        bad_hop_ra.clone(),
        Some(id),
        u32::try_from(bad_hop_ra.len())?,
    )?));
    link.events.push_back(ReceiveEvent::Frame(support::captured(
        ra_wire.clone(),
        Some(id),
        u32::try_from(ra_wire.len())?,
    )?));
    link.events.push_back(ReceiveEvent::TimedOut);

    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), RouterStatus::UnexpectedRouter);
    assert!(report.has_findings());
    assert_eq!(report.unmatched_packets(), 1);
    assert_eq!(report.observations().len(), 1);
    let ra = report
        .observations()
        .first()
        .ok_or("missing RA")?
        .advertisement();
    assert_eq!(ra.ethernet_mac, peer_mac()?);
    assert!(ra.managed);
    assert!(ra.other);
    assert_eq!(ra.preference, RouterPreference::High);
    assert_eq!(ra.router_lifetime_secs, 1800);
    assert_eq!(ra.prefixes.len(), 1);
    assert_eq!(ra.rdnss.len(), 1);
    assert!(!ra.has_lladdr_mismatch());
    Ok(())
}

#[test]
fn dhcpv6_probe_validates_advertise_and_detects_rogue_server() -> Result<(), Box<dyn Error>> {
    let source_ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x10);
    let server_ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x54);
    assert!(matches!(
        Dhcpv6Probe::new(local_mac()?, source_ip, [0, 0, 0], None, limits()?),
        Err(Dhcpv6PlanError::ZeroTransactionId)
    ));

    let xid = [0xab, 0xcd, 0xef];
    let allowed = MacAddress::new([0x02, 0x99, 0x99, 0x99, 0x99, 0x99])?;
    let probe = Dhcpv6Probe::new(local_mac()?, source_ip, xid, Some(vec![allowed]), limits()?)?;

    // Valid Advertise from unauthorized server + wrong-XID frame that must be ignored
    let rogue_wire = build_dhcpv6_advertise_frame(
        peer_mac()?.bytes(),
        local_mac()?.bytes(),
        server_ip,
        source_ip,
        xid,
        local_mac()?.bytes(),
    )?;
    let wrong_xid_wire = build_dhcpv6_advertise_frame(
        allowed.bytes(),
        local_mac()?.bytes(),
        server_ip,
        source_ip,
        [0x01, 0x02, 0x03],
        local_mac()?.bytes(),
    )?;

    let mut link = support::Link::new(Vec::new(), None)?;
    let id = link.source;
    link.events.push_back(ReceiveEvent::Frame(support::captured(
        wrong_xid_wire.clone(),
        Some(id),
        u32::try_from(wrong_xid_wire.len())?,
    )?));
    link.events.push_back(ReceiveEvent::Frame(support::captured(
        rogue_wire.clone(),
        Some(id),
        u32::try_from(rogue_wire.len())?,
    )?));
    link.events.push_back(ReceiveEvent::TimedOut);

    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), Dhcpv6Status::UnexpectedServer);
    assert_eq!(report.unmatched_packets(), 1);
    assert_eq!(report.observations().len(), 1);
    let adv = report
        .observations()
        .first()
        .ok_or("missing Advertise")?
        .advertise();
    assert_eq!(adv.server_mac, peer_mac()?);
    assert_eq!(adv.preference, Some(255));
    assert_eq!(adv.dns_servers.len(), 1);
    Ok(())
}

#[test]
fn dhcpv6_accepts_global_unicast_server_source() -> Result<(), Box<dyn Error>> {
    let source_ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
    let global_server_ip = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
    let probe = Dhcpv6Probe::new(
        local_mac()?,
        source_ip,
        [0x12, 0x34, 0x56],
        Some(vec![peer_mac()?]),
        limits()?,
    )?;
    let advertise_wire = build_dhcpv6_advertise_frame(
        peer_mac()?.bytes(),
        local_mac()?.bytes(),
        global_server_ip,
        source_ip,
        [0x12, 0x34, 0x56],
        local_mac()?.bytes(),
    )?;

    let mut link = support::Link::new(Vec::new(), None)?;
    let id = link.source;
    link.events.push_back(ReceiveEvent::Frame(support::captured(
        advertise_wire.clone(),
        Some(id),
        u32::try_from(advertise_wire.len())?,
    )?));
    link.events.push_back(ReceiveEvent::TimedOut);

    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), Dhcpv6Status::MatchedExpected);
    assert_eq!(report.observations().len(), 1);
    assert_eq!(
        report
            .observations()
            .first()
            .ok_or("missing Advertise")?
            .advertise()
            .server_ip,
        global_server_ip
    );
    Ok(())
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

#[test]
fn router_probe_checks_allowlist_bounds_sllao_mismatch_preferences_and_dedup()
-> Result<(), Box<dyn Error>> {
    let src_ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let router_ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0xfe);
    assert!(matches!(
        RouterProbe::new(local_mac()?, src_ip, Some(vec![peer_mac()?; 65]), limits()?,),
        Err(RouterPlanError::TooManyExpectedRouters)
    ));
    assert_eq!(RouterPreference::High.as_str(), "high");
    assert_eq!(RouterPreference::Medium.as_str(), "medium");
    assert_eq!(RouterPreference::Low.as_str(), "low");
    assert_eq!(RouterPreference::Reserved.as_str(), "reserved");

    // Expected router whose SLLAO disagrees with Ethernet source still triggers has_findings()
    let spoofed_lladdr = [0x02, 0xde, 0xad, 0xbe, 0xef, 0x01];
    let mismatched_sllao = build_ra_frame(
        peer_mac()?.bytes(),
        [0x33, 0x33, 0, 0, 0, 1],
        router_ip,
        Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1),
        255,
        spoofed_lladdr,
    )?;
    // Malformed RA with zero-length option (opt_units == 0) must be discarded
    let mut bad_opt = mismatched_sllao.clone();
    *bad_opt.get_mut(14 + 40 + 17).ok_or("sllao len")? = 0;
    let icmp_slice = bad_opt.get_mut(14 + 40..).ok_or("icmp")?;
    Icmpv6Packet::new_unchecked(icmp_slice)
        .fill_checksum(&router_ip, &Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1));

    let probe = RouterProbe::new(local_mac()?, src_ip, Some(vec![peer_mac()?]), limits()?)?;
    let mut link = support::Link::new(Vec::new(), None)?;
    let id = link.source;
    for frame in [bad_opt, mismatched_sllao.clone(), mismatched_sllao] {
        let len = u32::try_from(frame.len())?;
        link.events.push_back(ReceiveEvent::Frame(support::captured(
            frame,
            Some(id),
            len,
        )?));
    }
    link.events.push_back(ReceiveEvent::TimedOut);

    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), RouterStatus::MatchedExpected);
    assert!(report.has_findings());
    // Duplicate identical RA is deduplicated; malformed RA is counted unmatched
    assert_eq!(report.observations().len(), 1);
    assert_eq!(report.unmatched_packets(), 1);
    assert!(
        report
            .observations()
            .first()
            .ok_or("missing RA")?
            .advertisement()
            .has_lladdr_mismatch()
    );

    // No-reply and no-allowlist Observed statuses + error Display
    let mut empty = support::Link::new(vec![ReceiveEvent::TimedOut], None)?;
    assert_eq!(
        probe.run(&mut empty, &AtomicBool::new(false))?.status(),
        RouterStatus::NoReply
    );
    for (error, needle) in [
        (RouterPlanError::InvalidSource, "link-local"),
        (RouterPlanError::TooManyExpectedRouters, "allowlist"),
    ] {
        assert!(error.to_string().contains(needle));
        assert!(error.source().is_none());
    }
    Ok(())
}

fn build_dhcpv6_from_body(
    server_mac: [u8; 6],
    client_mac: [u8; 6],
    server_ip: Ipv6Addr,
    client_ip: Ipv6Addr,
    body: &[u8],
) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut ipv6_buf = vec![0_u8; 40 + 8 + body.len()];
    let ipv6_repr = Ipv6Repr {
        src_addr: server_ip,
        dst_addr: client_ip,
        next_header: IpProtocol::Udp,
        payload_len: 8 + body.len(),
        hop_limit: 64,
    };
    let mut ipv6_pkt = Ipv6Packet::new_unchecked(&mut ipv6_buf);
    ipv6_repr.emit(&mut ipv6_pkt);
    let mut udp_pkt = UdpPacket::new_unchecked(ipv6_pkt.payload_mut());
    UdpRepr {
        src_port: 547,
        dst_port: 546,
    }
    .emit(
        &mut udp_pkt,
        &IpAddress::Ipv6(server_ip),
        &IpAddress::Ipv6(client_ip),
        body.len(),
        |dst| dst.copy_from_slice(body),
        &ChecksumCapabilities::default(),
    );
    let eth = EthernetFrame {
        destination: client_mac,
        source: server_mac,
        vlan_tags: Vec::new(),
        field: FrameField::EtherType(0x86dd),
        payload: &ipv6_buf,
        padding: &[],
    };
    let mut wire = vec![0_u8; 14 + ipv6_buf.len()];
    l2_core::encode(&eth, &mut wire)?;
    Ok(wire)
}

#[test]
fn dhcpv6_validates_plan_bounds_status_code_malformed_options_and_dedup()
-> Result<(), Box<dyn Error>> {
    let client_ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x10);
    let server_ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x54);
    let xid = [0x11, 0x22, 0x33];
    assert!(matches!(
        Dhcpv6Probe::new(
            local_mac()?,
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            xid,
            None,
            limits()?,
        ),
        Err(Dhcpv6PlanError::InvalidSource)
    ));
    assert!(matches!(
        Dhcpv6Probe::new(
            local_mac()?,
            client_ip,
            xid,
            Some(vec![peer_mac()?; 65]),
            limits()?,
        ),
        Err(Dhcpv6PlanError::TooManyExpectedServers)
    ));

    let probe = Dhcpv6Probe::new(local_mac()?, client_ip, xid, None, limits()?)?;
    // Valid Advertise with Status Code = 2 (NoAddrsAvail)
    let mut valid_body = vec![2, xid[0], xid[1], xid[2], 0, 1, 0, 10, 0, 3, 0, 1];
    valid_body.extend_from_slice(&local_mac()?.bytes());
    valid_body.extend_from_slice(&[
        0, 2, 0, 4, 0xaa, 0xbb, 0xcc, 0xdd, 0, 13, 0, 4, 0, 2, b'n', b'o',
    ]);

    let mut no_server_id = vec![2, xid[0], xid[1], xid[2], 0, 1, 0, 10, 0, 3, 0, 1];
    no_server_id.extend_from_slice(&local_mac()?.bytes());
    let mut bad_pref = valid_body.clone();
    bad_pref.extend_from_slice(&[0, 7, 0, 2, 1, 2]);
    let mut bad_dns = valid_body.clone();
    bad_dns.extend_from_slice(&[0, 23, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8]);

    let mut link = support::Link::new(Vec::new(), None)?;
    let id = link.source;
    for body in [
        no_server_id,
        bad_pref,
        bad_dns,
        valid_body.clone(),
        valid_body,
    ] {
        let frame = build_dhcpv6_from_body(
            peer_mac()?.bytes(),
            local_mac()?.bytes(),
            server_ip,
            client_ip,
            &body,
        )?;
        let len = u32::try_from(frame.len())?;
        link.events.push_back(ReceiveEvent::Frame(support::captured(
            frame,
            Some(id),
            len,
        )?));
    }
    link.events.push_back(ReceiveEvent::TimedOut);

    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), Dhcpv6Status::Observed);
    assert_eq!(report.observations().len(), 1);
    assert_eq!(report.unmatched_packets(), 3);
    assert_eq!(
        report
            .observations()
            .first()
            .ok_or("missing Advertise")?
            .advertise()
            .status_code,
        Some(2)
    );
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
fn canary_monitor_handles_egress_tag_stripping_wrong_sequence_and_plan_errors()
-> Result<(), Box<dyn Error>> {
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

#[test]
fn canary_and_dhcpv6_plan_errors_have_descriptive_display() {
    use l2_active::canary::CanaryPlanError;

    for (error, needle) in [
        (CanaryPlanError::InvalidDestination, "destination"),
        (CanaryPlanError::InvalidDoubleTag, "double-tag"),
        (CanaryPlanError::InvalidSingleTag, "single-tag"),
    ] {
        assert!(error.to_string().contains(needle));
        assert!(error.source().is_none());
    }
    for (error, needle) in [
        (Dhcpv6PlanError::InvalidSource, "link-local"),
        (Dhcpv6PlanError::ZeroTransactionId, "non-zero"),
        (Dhcpv6PlanError::TooManyExpectedServers, "allowlist"),
    ] {
        assert!(error.to_string().contains(needle));
        assert!(error.source().is_none());
    }
}
