//! RFC 8415 `DHCPv6` Solicit encoding and Advertise validation/decoding

use std::net::Ipv6Addr;

use l2_core::MacAddress;
use l2_core::{EthernetFrame, FrameField};
use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{IpAddress, IpProtocol, Ipv6Packet, Ipv6Repr, UdpPacket, UdpRepr},
};

use super::{Dhcpv6Advertise, Dhcpv6PlanError, Dhcpv6Probe};

const IPV6_LEN: usize = 40;
const UDP_LEN: usize = 8;
// Solicit (4) + Client ID DUID-LL (4+10=14) + Elapsed Time (4+2=6) + ORO (4+4=8) = 32 bytes
const SOLICIT_BODY_LEN: usize = 32;
pub(super) const SOLICIT_FRAME_LEN: usize = 14 + IPV6_LEN + UDP_LEN + SOLICIT_BODY_LEN;

const ALL_DHCP_MAC: [u8; 6] = [0x33, 0x33, 0x00, 0x01, 0x00, 0x02];
const ALL_DHCP_IP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);
const CLIENT_PORT: u16 = 546;
const SERVER_PORT: u16 = 547;
const MSG_SOLICIT: u8 = 1;
const MSG_ADVERTISE: u8 = 2;
const OPT_CLIENT_ID: u16 = 1;
const OPT_SERVER_ID: u16 = 2;
const OPT_ORO: u16 = 6;
const OPT_PREFERENCE: u16 = 7;
const OPT_ELAPSED_TIME: u16 = 8;
const OPT_STATUS_CODE: u16 = 13;
const OPT_DNS_SERVERS: u16 = 23;
const OPT_DOMAIN_LIST: u16 = 24;
const MAX_OPTIONS: usize = 64;
const MAX_DUID_LEN: usize = 128;
const MAX_DNS_SERVERS: usize = 16;

const fn client_duid_ll(mac: MacAddress) -> [u8; 10] {
    let [m0, m1, m2, m3, m4, m5] = mac.bytes();
    // DUID-LL (type 3), Ethernet hardware type (1), 6-byte link-layer address
    [0x00, 0x03, 0x00, 0x01, m0, m1, m2, m3, m4, m5]
}

pub(super) fn solicit(
    source_mac: MacAddress,
    source_ip: Ipv6Addr,
    transaction: [u8; 3],
) -> Result<[u8; SOLICIT_FRAME_LEN], Dhcpv6PlanError> {
    let duid = client_duid_ll(source_mac);
    let mut dhcp = [0_u8; SOLICIT_BODY_LEN];
    // Header: msg-type + 3-byte transaction-id
    let mut pos = 0_usize;
    let write_slice = |buf: &mut [u8], cursor: &mut usize, src: &[u8]| {
        if let Some(dest) = buf.get_mut(*cursor..*cursor + src.len()) {
            dest.copy_from_slice(src);
            *cursor += src.len();
        }
    };
    write_slice(
        &mut dhcp,
        &mut pos,
        &[MSG_SOLICIT, transaction[0], transaction[1], transaction[2]],
    );
    // Option 1: Client Identifier (DUID-LL)
    write_slice(&mut dhcp, &mut pos, &OPT_CLIENT_ID.to_be_bytes());
    write_slice(&mut dhcp, &mut pos, &10_u16.to_be_bytes());
    write_slice(&mut dhcp, &mut pos, &duid);
    // Option 8: Elapsed Time = 0
    write_slice(&mut dhcp, &mut pos, &OPT_ELAPSED_TIME.to_be_bytes());
    write_slice(&mut dhcp, &mut pos, &2_u16.to_be_bytes());
    write_slice(&mut dhcp, &mut pos, &0_u16.to_be_bytes());
    // Option 6: Option Request Option (DNS recursive servers + domain search list)
    write_slice(&mut dhcp, &mut pos, &OPT_ORO.to_be_bytes());
    write_slice(&mut dhcp, &mut pos, &4_u16.to_be_bytes());
    write_slice(&mut dhcp, &mut pos, &OPT_DNS_SERVERS.to_be_bytes());
    write_slice(&mut dhcp, &mut pos, &OPT_DOMAIN_LIST.to_be_bytes());

    let ipv6_header = Ipv6Repr {
        src_addr: source_ip,
        dst_addr: ALL_DHCP_IP,
        next_header: IpProtocol::Udp,
        payload_len: UDP_LEN + SOLICIT_BODY_LEN,
        hop_limit: 1,
    };
    let udp_header = UdpRepr {
        src_port: CLIENT_PORT,
        dst_port: SERVER_PORT,
    };
    let mut payload = [0_u8; IPV6_LEN + UDP_LEN + SOLICIT_BODY_LEN];
    let mut ipv6 = Ipv6Packet::new_unchecked(&mut payload[..]);
    ipv6_header.emit(&mut ipv6);
    let mut udp = UdpPacket::new_unchecked(ipv6.payload_mut());
    udp_header.emit(
        &mut udp,
        &IpAddress::Ipv6(source_ip),
        &IpAddress::Ipv6(ALL_DHCP_IP),
        SOLICIT_BODY_LEN,
        |buf| buf.copy_from_slice(&dhcp),
        &ChecksumCapabilities::default(),
    );

    let ethernet = EthernetFrame {
        destination: ALL_DHCP_MAC,
        source: source_mac.bytes(),
        vlan_tags: l2_core::VlanTags::new(),
        field: FrameField::EtherType(0x86dd),
        payload: &payload,
        padding: &[],
    };
    let mut frame = [0_u8; SOLICIT_FRAME_LEN];
    l2_core::encode(&ethernet, &mut frame).map_err(Dhcpv6PlanError::Encode)?;
    Ok(frame)
}

pub(super) fn advertise(probe: &Dhcpv6Probe, bytes: &[u8]) -> Option<Dhcpv6Advertise> {
    let ethernet = l2_core::decode(bytes).ok()?;
    if !ethernet.vlan_tags.is_empty()
        || ethernet.field != FrameField::EtherType(0x86dd)
        || ethernet.destination != probe.source_mac.bytes()
    {
        return None;
    }
    let server_mac = MacAddress::new(ethernet.source).ok()?;
    let ip = Ipv6Packet::new_checked(ethernet.payload).ok()?;
    if ip.version() != 6
        || ip.next_header() != IpProtocol::Udp
        || ip.dst_addr() != probe.source_ip
        || ip.src_addr().is_unspecified()
        || ip.src_addr().is_multicast()
        || ip.src_addr().is_loopback()
    {
        return None;
    }
    let udp = UdpPacket::new_checked(ip.payload()).ok()?;
    // RFC 8200 §8.1 forbids a zero UDP checksum in IPv6; smoltcp treats zero as valid
    if udp.src_port() != SERVER_PORT
        || udp.dst_port() != CLIENT_PORT
        || usize::from(udp.len()) != ip.payload().len()
        || udp.checksum() == 0
        || !udp.verify_checksum(
            &IpAddress::Ipv6(ip.src_addr()),
            &IpAddress::Ipv6(ip.dst_addr()),
        )
    {
        return None;
    }
    let body = udp.payload();
    let header = body.get(..4)?;
    if *header.first()? != MSG_ADVERTISE || header.get(1..4)? != probe.transaction {
        return None;
    }
    let expected_duid = client_duid_ll(probe.source_mac);
    let parsed = parse_options(body.get(4..)?, &expected_duid)?;
    Some(Dhcpv6Advertise {
        server_mac,
        server_ip: ip.src_addr(),
        server_duid: parsed.server_duid?,
        preference: parsed.preference,
        dns_servers: parsed.dns_servers,
        status_code: parsed.status_code,
    })
}

struct ParsedAdvertise {
    client_matched: bool,
    server_duid: Option<Vec<u8>>,
    preference: Option<u8>,
    dns_servers: Vec<Ipv6Addr>,
    status_code: Option<u16>,
}

fn parse_options(mut remaining: &[u8], expected_client_duid: &[u8; 10]) -> Option<ParsedAdvertise> {
    let mut parsed = ParsedAdvertise {
        client_matched: false,
        server_duid: None,
        preference: None,
        dns_servers: Vec::new(),
        status_code: None,
    };
    let mut count = 0_usize;
    while !remaining.is_empty() {
        if count == MAX_OPTIONS {
            return None;
        }
        count += 1;
        let (hdr, rest) = remaining.split_at_checked(4)?;
        let code = u16::from_be_bytes([*hdr.first()?, *hdr.get(1)?]);
        let len = usize::from(u16::from_be_bytes([*hdr.get(2)?, *hdr.get(3)?]));
        let (value, next) = rest.split_at_checked(len)?;
        apply_option(code, value, expected_client_duid, &mut parsed)?;
        remaining = next;
    }
    parsed.client_matched.then_some(parsed)
}

fn apply_option(
    code: u16,
    value: &[u8],
    expected_client_duid: &[u8; 10],
    parsed: &mut ParsedAdvertise,
) -> Option<()> {
    match code {
        OPT_CLIENT_ID => {
            if parsed.client_matched || value != expected_client_duid {
                return None;
            }
            parsed.client_matched = true;
        }
        OPT_SERVER_ID => {
            if parsed.server_duid.is_some() || value.is_empty() || value.len() > MAX_DUID_LEN {
                return None;
            }
            parsed.server_duid = Some(value.to_vec());
        }
        OPT_PREFERENCE => {
            let [pref] = value else {
                return None;
            };
            parsed.preference = Some(*pref);
        }
        OPT_STATUS_CODE => {
            let status_bytes: [u8; 2] = value.get(..2)?.try_into().ok()?;
            parsed.status_code = Some(u16::from_be_bytes(status_bytes));
        }
        OPT_DNS_SERVERS => {
            let (chunks, remainder) = value.as_chunks::<16>();
            if !remainder.is_empty() {
                return None;
            }
            for &octets in chunks {
                if parsed.dns_servers.len() == MAX_DNS_SERVERS {
                    break;
                }
                parsed.dns_servers.push(Ipv6Addr::from(octets));
            }
        }
        _ => {}
    }
    Some(())
}
