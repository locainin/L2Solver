use std::{error::Error, net::Ipv4Addr, num::NonZeroU32, sync::atomic::AtomicBool, time::Duration};

use l2_active::{
    Limits, ReceiveEvent,
    dhcp::{
        DhcpRogueServerOutcome, DhcpRogueServerProbe, DhcpServerFinalResponse, DhcpServerLease,
        DhcpServerScope,
    },
};
use l2_core::MacAddress;
use l2_core::{EthernetFrame, FrameField};
use smoltcp::wire::{
    DhcpMessageType, DhcpPacket, DhcpRepr, EthernetAddress, IpAddress, IpProtocol, Ipv4Packet,
    UdpPacket,
};

use crate::support;

const SERVER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
const CLIENT_MAC: [u8; 6] = [2, 0, 0, 0, 0, 2];
const SERVER_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const OFFERED_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 50);
const TRANSACTION: u32 = 0x1234_5678;

fn limits() -> Result<Limits, Box<dyn Error>> {
    Ok(Limits::new(Duration::from_secs(1), 16, 16_384)?)
}

fn scope() -> Result<DhcpServerScope, Box<dyn Error>> {
    Ok(DhcpServerScope::new(
        MacAddress::new(SERVER_MAC)?,
        SERVER_IP,
        MacAddress::new(CLIENT_MAC)?,
        NonZeroU32::new(TRANSACTION).ok_or("zero transaction")?,
    )?)
}

fn lease() -> Result<DhcpServerLease, Box<dyn Error>> {
    Ok(DhcpServerLease::new(
        OFFERED_IP,
        Ipv4Addr::new(255, 255, 255, 0),
        SERVER_IP,
        Ipv4Addr::new(192, 0, 2, 53),
        3_600,
        1_800,
        "assessment.test",
    )?)
}

fn probe(final_response: DhcpServerFinalResponse) -> Result<DhcpRogueServerProbe, Box<dyn Error>> {
    Ok(DhcpRogueServerProbe::new(
        scope()?,
        lease()?,
        final_response,
        limits()?,
    )?)
}

fn client_frame(
    message_type: DhcpMessageType,
    source: [u8; 6],
    transaction: u32,
    requested_ip: Option<Ipv4Addr>,
    server_identifier: Option<Ipv4Addr>,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let representation = DhcpRepr {
        message_type,
        transaction_id: transaction,
        secs: 0,
        client_hardware_address: EthernetAddress(source),
        client_ip: Ipv4Addr::UNSPECIFIED,
        your_ip: Ipv4Addr::UNSPECIFIED,
        server_ip: Ipv4Addr::UNSPECIFIED,
        router: None,
        subnet_mask: None,
        relay_agent_ip: Ipv4Addr::UNSPECIFIED,
        broadcast: true,
        requested_ip,
        client_identifier: Some(EthernetAddress(source)),
        server_identifier,
        parameter_request_list: Some(&[1, 3, 6, 15, 51, 58]),
        dns_servers: None,
        max_size: Some(1_500),
        lease_duration: None,
        renew_duration: None,
        rebind_duration: None,
        additional_options: &[],
    };
    let mut dhcp = vec![0_u8; representation.buffer_len()];
    representation.emit(&mut DhcpPacket::new_checked(dhcp.as_mut_slice())?)?;

    let udp_len = 8_usize
        .checked_add(dhcp.len())
        .ok_or("UDP length overflow")?;
    let mut udp = vec![0_u8; udp_len];
    udp.get_mut(4..6)
        .ok_or("missing UDP length field")?
        .copy_from_slice(&u16::try_from(udp_len)?.to_be_bytes());
    let mut udp_packet = UdpPacket::new_checked(udp.as_mut_slice())?;
    udp_packet.set_src_port(68);
    udp_packet.set_dst_port(67);
    udp_packet.payload_mut().copy_from_slice(&dhcp);
    udp_packet.fill_checksum(
        &IpAddress::Ipv4(Ipv4Addr::UNSPECIFIED),
        &IpAddress::Ipv4(Ipv4Addr::BROADCAST),
    );

    let ip_len = 20_usize
        .checked_add(udp.len())
        .ok_or("IPv4 length overflow")?;
    let mut ip = vec![0_u8; ip_len];
    let mut ip_packet = Ipv4Packet::new_unchecked(ip.as_mut_slice());
    ip_packet.set_version(4);
    ip_packet.set_header_len(20);
    ip_packet.set_total_len(u16::try_from(ip_len)?);
    ip_packet.set_hop_limit(64);
    ip_packet.set_next_header(IpProtocol::Udp);
    ip_packet.set_src_addr(Ipv4Addr::UNSPECIFIED);
    ip_packet.set_dst_addr(Ipv4Addr::BROADCAST);
    ip_packet.payload_mut().copy_from_slice(&udp);
    ip_packet.fill_checksum();

    let ethernet = EthernetFrame {
        destination: [0xff; 6],
        source,
        vlan_tags: l2_core::VlanTags::new(),
        field: FrameField::EtherType(0x0800),
        payload: &ip,
        padding: &[],
    };
    let mut frame = vec![
        0_u8;
        14_usize
            .checked_add(ip.len())
            .ok_or("frame length overflow")?
    ];
    l2_core::encode(&ethernet, &mut frame)?;
    Ok(frame)
}

fn captured(bytes: Vec<u8>) -> Result<ReceiveEvent, Box<dyn Error>> {
    let len = u32::try_from(bytes.len())?;
    Ok(ReceiveEvent::Frame(support::captured(
        bytes,
        Some(support::identity()?),
        len,
    )?))
}

struct Response {
    message_type: DhcpMessageType,
    transaction_id: u32,
    client_mac: [u8; 6],
    your_ip: Ipv4Addr,
    server_identifier: Option<Ipv4Addr>,
    router: Option<Ipv4Addr>,
    subnet_mask: Option<Ipv4Addr>,
    lease_duration: Option<u32>,
    renew_duration: Option<u32>,
    dns_server: Option<Ipv4Addr>,
}

fn response(frame: &[u8]) -> Result<Response, Box<dyn Error>> {
    let ethernet = l2_core::decode(frame)?;
    assert_eq!(ethernet.source, SERVER_MAC);
    assert_eq!(ethernet.destination, [0xff; 6]);
    let ip = Ipv4Packet::new_checked(ethernet.payload)?;
    assert_eq!(ip.src_addr(), SERVER_IP);
    assert_eq!(ip.dst_addr(), Ipv4Addr::BROADCAST);
    assert!(ip.verify_checksum());
    let udp = UdpPacket::new_checked(ip.payload())?;
    assert_eq!((udp.src_port(), udp.dst_port()), (67, 68));
    assert!(udp.verify_checksum(
        &IpAddress::Ipv4(SERVER_IP),
        &IpAddress::Ipv4(Ipv4Addr::BROADCAST),
    ));
    let packet = DhcpPacket::new_checked(udp.payload())?;
    let representation = DhcpRepr::parse(&packet)?;
    Ok(Response {
        message_type: representation.message_type,
        transaction_id: representation.transaction_id,
        client_mac: representation.client_hardware_address.0,
        your_ip: representation.your_ip,
        server_identifier: representation.server_identifier,
        router: representation.router,
        subnet_mask: representation.subnet_mask,
        lease_duration: representation.lease_duration,
        renew_duration: representation.renew_duration,
        dns_server: representation
            .dns_servers
            .as_ref()
            .and_then(|servers| servers.first())
            .copied(),
    })
}

#[test]
fn authorized_exchange_correlates_both_client_messages_and_sends_ack() -> Result<(), Box<dyn Error>>
{
    let probe = probe(DhcpServerFinalResponse::Ack)?;
    let wrong_client = client_frame(
        DhcpMessageType::Discover,
        [2, 0, 0, 0, 0, 3],
        TRANSACTION,
        None,
        None,
    )?;
    let wrong_transaction = client_frame(
        DhcpMessageType::Discover,
        CLIENT_MAC,
        TRANSACTION.wrapping_add(1),
        None,
        None,
    )?;
    let discover = client_frame(
        DhcpMessageType::Discover,
        CLIENT_MAC,
        TRANSACTION,
        None,
        None,
    )?;
    let wrong_request = client_frame(
        DhcpMessageType::Request,
        CLIENT_MAC,
        TRANSACTION,
        Some(OFFERED_IP),
        Some(Ipv4Addr::new(192, 0, 2, 99)),
    )?;
    let request = client_frame(
        DhcpMessageType::Request,
        CLIENT_MAC,
        TRANSACTION,
        Some(OFFERED_IP),
        Some(SERVER_IP),
    )?;
    let mut link = support::Link::new(
        vec![
            captured(wrong_client)?,
            captured(wrong_transaction)?,
            captured(discover.clone())?,
            captured(wrong_request)?,
            captured(request.clone())?,
        ],
        Some(0),
    )?;

    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.outcome(), DhcpRogueServerOutcome::Acknowledged);
    assert_eq!(link.sent.len(), 2);
    assert_eq!(report.discovery().received_packets(), 3);
    assert_eq!(
        report
            .request()
            .ok_or("missing request summary")?
            .received_packets(),
        2
    );
    assert_eq!(
        report.discover_frame().ok_or("missing discover")?.bytes(),
        discover
    );
    assert_eq!(
        report.request_frame().ok_or("missing request")?.bytes(),
        request
    );

    let offer = response(link.sent.first().ok_or("missing offer")?)?;
    assert_eq!(offer.message_type, DhcpMessageType::Offer);
    assert_eq!(offer.transaction_id, TRANSACTION);
    assert_eq!(offer.client_mac, CLIENT_MAC);
    assert_eq!(offer.your_ip, OFFERED_IP);
    assert_eq!(offer.server_identifier, Some(SERVER_IP));
    assert_eq!(offer.router, Some(SERVER_IP));
    assert_eq!(offer.subnet_mask, Some(Ipv4Addr::new(255, 255, 255, 0)));
    assert_eq!(offer.lease_duration, Some(3_600));
    assert_eq!(offer.renew_duration, Some(1_800));
    assert_eq!(offer.dns_server, Some(Ipv4Addr::new(192, 0, 2, 53)));

    let ack = response(link.sent.get(1).ok_or("missing ACK")?)?;
    assert_eq!(ack.message_type, DhcpMessageType::Ack);
    assert_eq!(ack.your_ip, OFFERED_IP);
    Ok(())
}

#[test]
fn configured_nak_is_typed_and_omits_lease_configuration() -> Result<(), Box<dyn Error>> {
    let probe = probe(DhcpServerFinalResponse::Nak)?;
    let discover = client_frame(
        DhcpMessageType::Discover,
        CLIENT_MAC,
        TRANSACTION,
        None,
        None,
    )?;
    let request = client_frame(
        DhcpMessageType::Request,
        CLIENT_MAC,
        TRANSACTION,
        Some(OFFERED_IP),
        Some(SERVER_IP),
    )?;
    let mut link = support::Link::new(vec![captured(discover)?, captured(request)?], Some(0))?;

    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.outcome(), DhcpRogueServerOutcome::Rejected);
    assert_eq!(link.sent.len(), 2);
    let nak = response(link.sent.get(1).ok_or("missing NAK")?)?;
    assert_eq!(nak.message_type, DhcpMessageType::Nak);
    assert_eq!(nak.your_ip, Ipv4Addr::UNSPECIFIED);
    assert_eq!(nak.router, None);
    assert_eq!(nak.subnet_mask, None);
    assert_eq!(nak.lease_duration, None);
    Ok(())
}

#[test]
fn request_timeout_finishes_after_exactly_one_offer() -> Result<(), Box<dyn Error>> {
    let probe = probe(DhcpServerFinalResponse::Ack)?;
    let discover = client_frame(
        DhcpMessageType::Discover,
        CLIENT_MAC,
        TRANSACTION,
        None,
        None,
    )?;
    let mut link = support::Link::new(vec![captured(discover)?, ReceiveEvent::TimedOut], Some(0))?;

    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.outcome(), DhcpRogueServerOutcome::NoRequest);
    assert_eq!(link.sent, vec![probe.offer_frame().to_vec()]);
    assert!(report.request_frame().is_none());
    assert!(report.final_response().is_none());
    Ok(())
}

#[test]
fn absent_authorized_discover_never_transmits() -> Result<(), Box<dyn Error>> {
    let probe = probe(DhcpServerFinalResponse::Ack)?;
    let unrelated = client_frame(
        DhcpMessageType::Discover,
        CLIENT_MAC,
        TRANSACTION.wrapping_add(1),
        None,
        None,
    )?;
    let mut link = support::Link::new(vec![captured(unrelated)?, ReceiveEvent::TimedOut], Some(0))?;

    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.outcome(), DhcpRogueServerOutcome::NoDiscover);
    assert_eq!(link.sent.as_slice(), &[] as &[Vec<u8>]);
    assert!(report.offer().is_none());
    assert!(report.discover_frame().is_none());
    Ok(())
}

#[test]
fn scope_and_lease_reject_ambiguous_or_unbounded_values() -> Result<(), Box<dyn Error>> {
    let server = MacAddress::new(SERVER_MAC)?;
    let client = MacAddress::new(CLIENT_MAC)?;
    let transaction = NonZeroU32::new(TRANSACTION).ok_or("zero transaction")?;
    assert!(DhcpServerScope::new(server, SERVER_IP, server, transaction).is_err());
    assert!(DhcpServerScope::new(server, Ipv4Addr::BROADCAST, client, transaction).is_err());

    assert!(
        DhcpServerLease::new(
            OFFERED_IP,
            Ipv4Addr::new(255, 0, 255, 0),
            SERVER_IP,
            Ipv4Addr::new(192, 0, 2, 53),
            3_600,
            1_800,
            "assessment.test",
        )
        .is_err()
    );
    assert!(
        DhcpServerLease::new(
            OFFERED_IP,
            Ipv4Addr::new(255, 255, 255, 0),
            SERVER_IP,
            Ipv4Addr::new(192, 0, 2, 53),
            3_600,
            3_600,
            "assessment.test",
        )
        .is_err()
    );
    assert!(
        DhcpServerLease::new(
            OFFERED_IP,
            Ipv4Addr::new(255, 255, 255, 0),
            SERVER_IP,
            Ipv4Addr::new(192, 0, 2, 53),
            3_600,
            1_800,
            &"a".repeat(64),
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn request_phase_inherits_remaining_capture_budget() -> Result<(), Box<dyn Error>> {
    // Allow exactly 1 received packet across the entire exchange so Request cannot reset the budget
    let tight_limits = Limits::new(Duration::from_secs(1), 1, 16_384)?;
    let probe = DhcpRogueServerProbe::new(
        scope()?,
        lease()?,
        DhcpServerFinalResponse::Ack,
        tight_limits,
    )?;
    let discover = client_frame(
        DhcpMessageType::Discover,
        CLIENT_MAC,
        TRANSACTION,
        None,
        None,
    )?;
    let request = client_frame(
        DhcpMessageType::Request,
        CLIENT_MAC,
        TRANSACTION,
        Some(OFFERED_IP),
        Some(SERVER_IP),
    )?;
    let mut link = support::Link::new(vec![captured(discover)?, captured(request)?], Some(0))?;

    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.outcome(), DhcpRogueServerOutcome::NoRequest);
    assert_eq!(report.discovery().received_packets(), 1);
    let request_summary = report.request().ok_or("missing request phase summary")?;
    assert_eq!(request_summary.received_packets(), 0);
    assert_eq!(
        request_summary.stop_reason(),
        l2_active::StopReason::PacketLimit
    );
    Ok(())
}

#[test]
fn run_until_clamps_shared_deadline_once_at_entry() -> Result<(), Box<dyn Error>> {
    let short_limits = Limits::new(Duration::from_millis(40), 16, 16_384)?;
    let probe = DhcpRogueServerProbe::new(
        scope()?,
        lease()?,
        DhcpServerFinalResponse::Ack,
        short_limits,
    )?;
    let discover = client_frame(
        DhcpMessageType::Discover,
        CLIENT_MAC,
        TRANSACTION,
        None,
        None,
    )?;
    let request = client_frame(
        DhcpMessageType::Request,
        CLIENT_MAC,
        TRANSACTION,
        Some(OFFERED_IP),
        Some(SERVER_IP),
    )?;
    let mut link = support::Link::new(vec![captured(discover)?, captured(request)?], Some(0))?;
    // First receive consumes the entire 40ms timeout ceiling; an outer 10s deadline must not extend it
    link.receive_delay = Duration::from_millis(50);

    let report = probe.run_until(
        &mut link,
        &AtomicBool::new(false),
        std::time::Instant::now() + Duration::from_secs(10),
    )?;
    assert_eq!(report.outcome(), DhcpRogueServerOutcome::OfferNotSent);
    let offer = report.offer().ok_or("missing offer summary")?;
    assert_eq!(offer.sent_packets(), 0);
    assert_eq!(offer.stop_reason(), l2_active::StopReason::Deadline);
    Ok(())
}
