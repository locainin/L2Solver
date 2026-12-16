use std::{error::Error, net::Ipv4Addr, num::NonZeroU16, sync::atomic::AtomicBool, time::Duration};

use l2_active::{
    Limits, ReceiveEvent,
    mpls::{MPLS_PROBE_SENDS, MplsIcmpEchoProbe, MplsProbeLabels, MplsTcpSynProbe, MplsUdpProbe},
};
use l2_canary::{AgentId, AgentKey, Canary, CanaryIdentity, RunId, SessionKey, UnverifiedCanary};
use l2_onpath::MacAddress;
use smoltcp::wire::{
    Icmpv4Message, Icmpv4Packet, IpAddress, IpProtocol, Ipv4Packet, TcpPacket, UdpPacket,
};

use crate::support;

fn probe(labels: MplsProbeLabels) -> Result<(MplsUdpProbe, SessionKey), Box<dyn Error>> {
    let source_agent = AgentId::new([0x22; 16])?;
    let identity = CanaryIdentity::new(
        RunId::from_recorded([0x11; 16])?,
        source_agent,
        AgentId::new([0x33; 16])?,
    )?;
    let canary = Canary::new(identity, 1, [0x44; 16])?;
    let key = SessionKey::derive(&AgentKey::new(source_agent, &[0x55; 32])?, &identity)?;
    let probe = MplsUdpProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        MacAddress::new([2, 0, 0, 0, 0, 2])?,
        labels,
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(192, 0, 2, 2),
        NonZeroU16::new(49_000).ok_or("zero source port")?,
        NonZeroU16::new(49_001).ok_or("zero destination port")?,
        &canary,
        &key,
        Limits::new(Duration::from_secs(1), 32, 65_536)?,
    )?;
    Ok((probe, key))
}

#[test]
fn double_label_udp_probe_encodes_checksums_and_authenticated_payload() -> Result<(), Box<dyn Error>>
{
    let (probe, key) = probe(MplsProbeLabels::Double {
        outer: 100_000,
        inner: 200_000,
    })?;
    assert_eq!(MPLS_PROBE_SENDS, 1);
    assert_eq!(probe.labels(), &[100_000, 200_000]);

    let ethernet = l2_core::decode(probe.frame())?;
    assert_eq!(ethernet.field, l2_core::FrameField::EtherType(0x8847));
    assert_eq!(ethernet.destination, [2, 0, 0, 0, 0, 2]);
    let outer = u32::from_be_bytes(
        ethernet
            .payload
            .get(..4)
            .ok_or("missing outer label")?
            .try_into()?,
    );
    let inner = u32::from_be_bytes(
        ethernet
            .payload
            .get(4..8)
            .ok_or("missing inner label")?
            .try_into()?,
    );
    assert_eq!((outer >> 12, outer & 0x100), (100_000, 0));
    assert_eq!((inner >> 12, inner & 0x100), (200_000, 0x100));
    assert_eq!(
        (u8::try_from(outer & 0xff)?, u8::try_from(inner & 0xff)?),
        (64, 64)
    );

    let ip = Ipv4Packet::new_checked(
        ethernet
            .payload
            .get(8..)
            .ok_or("missing inner IPv4 packet")?,
    )?;
    assert!(ip.verify_checksum());
    assert_eq!(ip.src_addr(), probe.source_ip());
    assert_eq!(ip.dst_addr(), probe.destination_ip());
    let udp = UdpPacket::new_checked(ip.payload())?;
    assert_eq!(udp.src_port(), probe.source_port().get());
    assert_eq!(udp.dst_port(), probe.destination_port().get());
    assert!(udp.verify_checksum(
        &IpAddress::Ipv4(ip.src_addr()),
        &IpAddress::Ipv4(ip.dst_addr())
    ));
    let verified = l2_canary::verify_for(
        UnverifiedCanary::new(udp.payload()),
        &key,
        &probe.canary_identity(),
    )?;
    assert_eq!(verified.as_canary().sequence(), 1);
    Ok(())
}

#[test]
fn udp_probe_sends_exactly_one_frame() -> Result<(), Box<dyn Error>> {
    let (probe, _) = probe(MplsProbeLabels::Single(100_000))?;
    let ethernet = l2_core::decode(probe.frame())?;
    let entry = u32::from_be_bytes(
        ethernet
            .payload
            .get(..4)
            .ok_or("missing single label")?
            .try_into()?,
    );
    assert_eq!(entry >> 12, 100_000);
    assert_eq!(entry & 0x100, 0x100);
    let mut link = support::Link::new(vec![ReceiveEvent::TimedOut], Some(0))?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(link.sent, [probe.frame()]);
    assert_eq!(report.summary().sent_packets(), 1);
    assert_eq!(
        report.summary().sent_bytes(),
        u64::try_from(probe.frame().len())?
    );
    Ok(())
}

#[test]
fn udp_probe_rejects_reserved_or_oversized_labels() {
    assert!(probe(MplsProbeLabels::Single(15)).is_err());
    assert!(probe(MplsProbeLabels::Single(1_048_576)).is_err());
    assert!(
        probe(MplsProbeLabels::Double {
            outer: 100_000,
            inner: 7,
        })
        .is_err()
    );
}

#[test]
fn authenticated_payload_reconstruction_is_exact_and_identity_bound() -> Result<(), Box<dyn Error>>
{
    let (probe, _) = probe(MplsProbeLabels::Double {
        outer: 100_000,
        inner: 200_000,
    })?;
    let reconstructed = MplsUdpProbe::from_authenticated_payload(
        probe.source_mac(),
        probe.destination_mac(),
        MplsProbeLabels::Double {
            outer: 100_000,
            inner: 200_000,
        },
        probe.source_ip(),
        probe.destination_ip(),
        probe.source_port(),
        probe.destination_port(),
        probe.canary_identity(),
        *probe.payload(),
        probe.limits(),
    )?;
    assert_eq!(reconstructed.frame(), probe.frame());

    let mut changed = *probe.payload();
    let run_byte = changed
        .get_mut(l2_canary::RUN_ID_OFFSET)
        .ok_or("missing run identity")?;
    *run_byte ^= 1;
    assert!(
        MplsUdpProbe::from_authenticated_payload(
            probe.source_mac(),
            probe.destination_mac(),
            MplsProbeLabels::Double {
                outer: 100_000,
                inner: 200_000,
            },
            probe.source_ip(),
            probe.destination_ip(),
            probe.source_port(),
            probe.destination_port(),
            probe.canary_identity(),
            changed,
            probe.limits(),
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn tcp_syn_probe_encodes_a_valid_double_label_packet() -> Result<(), Box<dyn Error>> {
    let limits = Limits::new(Duration::from_secs(1), 32, 65_536)?;
    let probe = MplsTcpSynProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        MacAddress::new([2, 0, 0, 0, 0, 2])?,
        MplsProbeLabels::Double {
            outer: 100_000,
            inner: 200_000,
        },
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(192, 0, 2, 2),
        NonZeroU16::new(49_000).ok_or("zero source port")?,
        NonZeroU16::new(443).ok_or("zero destination port")?,
        0x1234_5678,
        limits,
    )?;
    assert_eq!(probe.labels(), &[100_000, 200_000]);
    assert_eq!(probe.sequence(), 0x1234_5678);
    let ethernet = l2_core::decode(probe.frame())?;
    let outer = u32::from_be_bytes(
        ethernet
            .payload
            .get(..4)
            .ok_or("missing outer label")?
            .try_into()?,
    );
    let inner = u32::from_be_bytes(
        ethernet
            .payload
            .get(4..8)
            .ok_or("missing inner label")?
            .try_into()?,
    );
    assert_eq!(
        (outer >> 12, (outer >> 8) & 1, outer & 0xff),
        (100_000, 0, 64)
    );
    assert_eq!(
        (inner >> 12, (inner >> 8) & 1, inner & 0xff),
        (200_000, 1, 64)
    );
    let ip = Ipv4Packet::new_checked(
        ethernet
            .payload
            .get(8..)
            .ok_or("missing double-label IPv4 packet")?,
    )?;
    assert!(ip.verify_checksum());
    assert_eq!(ip.next_header(), IpProtocol::Tcp);
    let tcp = TcpPacket::new_checked(ip.payload())?;
    assert_eq!(tcp.src_port(), 49_000);
    assert_eq!(tcp.dst_port(), 443);
    assert_eq!(
        u32::from_be_bytes(tcp.seq_number().0.to_be_bytes()),
        0x1234_5678
    );
    assert!(tcp.syn());
    assert!(!tcp.ack());
    assert_eq!(tcp.payload(), []);
    assert!(tcp.verify_checksum(
        &IpAddress::Ipv4(ip.src_addr()),
        &IpAddress::Ipv4(ip.dst_addr())
    ));
    Ok(())
}

#[test]
fn icmp_echo_probe_encodes_a_valid_single_label_packet() -> Result<(), Box<dyn Error>> {
    let limits = Limits::new(Duration::from_secs(1), 32, 65_536)?;
    let probe = MplsIcmpEchoProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        MacAddress::new([2, 0, 0, 0, 0, 2])?,
        MplsProbeLabels::Single(100_000),
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(192, 0, 2, 2),
        0x1234,
        7,
        limits,
    )?;
    assert_eq!(probe.identifier(), 0x1234);
    assert_eq!(probe.sequence(), 7);
    let ethernet = l2_core::decode(probe.frame())?;
    let label = u32::from_be_bytes(
        ethernet
            .payload
            .get(..4)
            .ok_or("missing MPLS label")?
            .try_into()?,
    );
    assert_eq!(
        (label >> 12, (label >> 8) & 1, label & 0xff),
        (100_000, 1, 64)
    );
    let ip = Ipv4Packet::new_checked(
        ethernet
            .payload
            .get(4..)
            .ok_or("missing single-label IPv4 packet")?,
    )?;
    assert!(ip.verify_checksum());
    assert_eq!(ip.next_header(), IpProtocol::Icmp);
    let icmp = Icmpv4Packet::new_checked(ip.payload())?;
    assert_eq!(icmp.msg_type(), Icmpv4Message::EchoRequest);
    assert_eq!(icmp.msg_code(), 0);
    assert_eq!(icmp.echo_ident(), 0x1234);
    assert_eq!(icmp.echo_seq_no(), 7);
    assert!(icmp.verify_checksum());
    assert_eq!(icmp.data(), []);
    Ok(())
}

#[test]
fn tcp_and_icmp_probes_each_send_exactly_once() -> Result<(), Box<dyn Error>> {
    let limits = Limits::new(Duration::from_secs(1), 32, 65_536)?;
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let destination = MacAddress::new([2, 0, 0, 0, 0, 2])?;
    let source_ip = Ipv4Addr::new(192, 0, 2, 1);
    let destination_ip = Ipv4Addr::new(192, 0, 2, 2);
    let tcp = MplsTcpSynProbe::new(
        source,
        destination,
        MplsProbeLabels::Single(100_000),
        source_ip,
        destination_ip,
        NonZeroU16::new(49_000).ok_or("zero source port")?,
        NonZeroU16::new(443).ok_or("zero destination port")?,
        1,
        limits,
    )?;
    let icmp = MplsIcmpEchoProbe::new(
        source,
        destination,
        MplsProbeLabels::Single(100_000),
        source_ip,
        destination_ip,
        1,
        1,
        limits,
    )?;
    let mut tcp_link = support::Link::new(vec![ReceiveEvent::TimedOut], Some(0))?;
    let tcp_report = tcp.run(&mut tcp_link, &AtomicBool::new(false))?;
    let mut icmp_link = support::Link::new(vec![ReceiveEvent::TimedOut], Some(0))?;
    let icmp_report = icmp.run(&mut icmp_link, &AtomicBool::new(false))?;
    assert_eq!(tcp_link.sent, [tcp.frame()]);
    assert_eq!(icmp_link.sent, [icmp.frame()]);
    assert_eq!(tcp_report.summary().sent_packets(), 1);
    assert_eq!(icmp_report.summary().sent_packets(), 1);
    Ok(())
}

#[test]
fn tcp_and_icmp_probes_reject_invalid_scope() -> Result<(), Box<dyn Error>> {
    let limits = Limits::new(Duration::from_secs(1), 32, 65_536)?;
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let destination = MacAddress::new([2, 0, 0, 0, 0, 2])?;
    let address = Ipv4Addr::new(192, 0, 2, 1);
    assert!(
        MplsTcpSynProbe::new(
            source,
            destination,
            MplsProbeLabels::Single(15),
            address,
            Ipv4Addr::new(192, 0, 2, 2),
            NonZeroU16::new(49_000).ok_or("zero source port")?,
            NonZeroU16::new(443).ok_or("zero destination port")?,
            1,
            limits,
        )
        .is_err()
    );
    assert!(
        MplsIcmpEchoProbe::new(
            source,
            destination,
            MplsProbeLabels::Single(100_000),
            address,
            address,
            1,
            1,
            limits,
        )
        .is_err()
    );
    Ok(())
}
