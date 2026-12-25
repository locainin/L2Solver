//! Strict DHCP client-message matching and fixed server reply encoding

use std::net::Ipv4Addr;

use l2_core::FrameField;
use smoltcp::wire::{
    ArpHardware, DhcpMessageType, DhcpOpCode, DhcpOption, DhcpPacket, DhcpRepr, EthernetAddress,
    IpAddress, IpProtocol, Ipv4Packet, UdpPacket,
};

use crate::wire::{
    ETHERNET_HEADER_LEN, IPV4_ETHER_TYPE, IPV4_HEADER_LEN, UDP_HEADER_LEN, fill_ipv4_header,
    fill_udp_header, write_ethernet_header,
};

use super::types::{DhcpRogueServerError, DhcpServerLease, DhcpServerScope};

const DHCP_RENEW_OPTION: u8 = 58;
const DHCP_DOMAIN_OPTION: u8 = 15;
const DHCP_DNS_OPTION: u8 = 6;

pub(super) fn client_message(
    frame: &[u8],
    scope: DhcpServerScope,
    lease: &DhcpServerLease,
    expected: DhcpMessageType,
) -> bool {
    let Ok(ethernet) = l2_core::decode(frame) else {
        return false;
    };
    if ethernet.field != FrameField::EtherType(0x0800)
        || !ethernet.vlan_tags.is_empty()
        || ethernet.source != scope.client_mac().bytes()
        || (ethernet.destination != [0xff; 6] && ethernet.destination != scope.server_mac().bytes())
    {
        return false;
    }
    let Ok(ip) = Ipv4Packet::new_checked(ethernet.payload) else {
        return false;
    };
    if ip.version() != 4
        || ip.next_header() != IpProtocol::Udp
        || usize::from(ip.total_len()) != ethernet.payload.len()
        || !ip.verify_checksum()
        || ip.src_addr() != Ipv4Addr::UNSPECIFIED
        || ip.dst_addr() != Ipv4Addr::BROADCAST
        || ip.more_frags()
        || ip.frag_offset() != 0
        || ethernet
            .payload
            .get(6)
            .is_none_or(|flags| flags & 0x80 != 0)
    {
        return false;
    }
    let Ok(udp) = UdpPacket::new_checked(ip.payload()) else {
        return false;
    };
    if udp.src_port() != 68
        || udp.dst_port() != 67
        || usize::from(udp.len()) != ip.payload().len()
        || (udp.checksum() != 0
            && !udp.verify_checksum(
                &IpAddress::Ipv4(ip.src_addr()),
                &IpAddress::Ipv4(ip.dst_addr()),
            ))
    {
        return false;
    }
    let Ok(packet) = DhcpPacket::new_checked(udp.payload()) else {
        return false;
    };
    if packet.opcode() != DhcpOpCode::Request
        || packet.hardware_type() != ArpHardware::Ethernet
        || packet.hardware_len() != 6
        || packet.magic_number() != 0x6382_5363
    {
        return false;
    }
    let Ok(representation) = DhcpRepr::parse(&packet) else {
        return false;
    };
    if representation.message_type != expected
        || representation.transaction_id != scope.transaction().get()
        || representation.secs != 0
        || representation.client_hardware_address.0 != scope.client_mac().bytes()
        || representation.client_ip != Ipv4Addr::UNSPECIFIED
        || representation.relay_agent_ip != Ipv4Addr::UNSPECIFIED
        || !representation.broadcast
        || representation
            .client_identifier
            .is_some_and(|identity| identity.0 != scope.client_mac().bytes())
    {
        return false;
    }
    match expected {
        DhcpMessageType::Discover => representation.server_identifier.is_none(),
        DhcpMessageType::Request => {
            representation.requested_ip == Some(lease.address())
                && representation.server_identifier == Some(scope.server_ip())
        }
        _ => false,
    }
}

pub(super) fn encode_reply(
    scope: DhcpServerScope,
    lease: &DhcpServerLease,
    message_type: DhcpMessageType,
) -> Result<Vec<u8>, DhcpRogueServerError> {
    let configured = message_type != DhcpMessageType::Nak;
    let renew = lease.renew_seconds().to_be_bytes();
    let dns = lease.dns_server().octets();
    let option_storage = [
        DhcpOption {
            kind: DHCP_RENEW_OPTION,
            data: &renew,
        },
        DhcpOption {
            kind: DHCP_DNS_OPTION,
            data: &dns,
        },
        DhcpOption {
            kind: DHCP_DOMAIN_OPTION,
            data: lease.domain().as_bytes(),
        },
    ];
    let additional = if configured {
        option_storage.as_slice()
    } else {
        &[]
    };
    let your_ip = if configured {
        lease.address()
    } else {
        Ipv4Addr::UNSPECIFIED
    };
    let server_ip = if configured {
        scope.server_ip()
    } else {
        Ipv4Addr::UNSPECIFIED
    };
    let representation = DhcpRepr {
        message_type,
        transaction_id: scope.transaction().get(),
        secs: 0,
        client_hardware_address: EthernetAddress(scope.client_mac().bytes()),
        client_ip: Ipv4Addr::UNSPECIFIED,
        your_ip,
        server_ip,
        router: configured.then_some(lease.router()),
        subnet_mask: configured.then_some(lease.subnet_mask()),
        relay_agent_ip: Ipv4Addr::UNSPECIFIED,
        broadcast: true,
        requested_ip: None,
        client_identifier: None,
        server_identifier: Some(scope.server_ip()),
        parameter_request_list: None,
        dns_servers: None,
        max_size: None,
        lease_duration: configured.then_some(lease.lease_seconds()),
        renew_duration: None,
        rebind_duration: None,
        additional_options: additional,
    };
    emit_server_frame(scope, &representation)
}

fn emit_server_frame(
    scope: DhcpServerScope,
    representation: &DhcpRepr<'_>,
) -> Result<Vec<u8>, DhcpRogueServerError> {
    // Emit Ethernet, IPv4, UDP, and DHCP headers directly into one fallibly reserved buffer
    let udp_offset = ETHERNET_HEADER_LEN + IPV4_HEADER_LEN;
    let dhcp_offset = udp_offset + UDP_HEADER_LEN;
    let frame_len = dhcp_offset
        .checked_add(representation.buffer_len())
        .ok_or(DhcpRogueServerError::Encoding)?;
    let mut frame = zeroed(frame_len)?;
    write_ethernet_header(
        &mut frame,
        [0xff; 6],
        scope.server_mac().bytes(),
        IPV4_ETHER_TYPE,
    )
    .ok_or(DhcpRogueServerError::Encoding)?;
    let dhcp_slice = frame
        .get_mut(dhcp_offset..)
        .ok_or(DhcpRogueServerError::Encoding)?;
    let mut dhcp_packet =
        DhcpPacket::new_checked(dhcp_slice).map_err(|_| DhcpRogueServerError::Encoding)?;
    representation
        .emit(&mut dhcp_packet)
        .map_err(|_| DhcpRogueServerError::Encoding)?;
    fill_udp_header(
        frame
            .get_mut(udp_offset..)
            .ok_or(DhcpRogueServerError::Encoding)?,
        IpAddress::Ipv4(scope.server_ip()),
        IpAddress::Ipv4(Ipv4Addr::BROADCAST),
        67,
        68,
    )
    .ok_or(DhcpRogueServerError::Encoding)?;
    fill_ipv4_header(
        frame
            .get_mut(ETHERNET_HEADER_LEN..)
            .ok_or(DhcpRogueServerError::Encoding)?,
        scope.server_ip(),
        Ipv4Addr::BROADCAST,
        64,
        IpProtocol::Udp,
    )
    .ok_or(DhcpRogueServerError::Encoding)?;
    Ok(frame)
}

fn zeroed(length: usize) -> Result<Vec<u8>, DhcpRogueServerError> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|_| DhcpRogueServerError::Allocation)?;
    bytes.resize(length, 0);
    Ok(bytes)
}
