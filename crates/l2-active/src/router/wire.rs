//! RFC 4861 Router Solicitation encoding and Router Advertisement decoding

use std::net::Ipv6Addr;

use l2_core::MacAddress;
use l2_core::{EthernetFrame, FrameField};
use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{
        Icmpv6Message, Icmpv6Packet, Icmpv6Repr, IpProtocol, Ipv6Packet, Ipv6Repr, NdiscRepr,
        RawHardwareAddress,
    },
};

use super::{
    AdvertisedPrefix, RouterAdvertisement, RouterPlanError, RouterPreference, RouterProbe,
};

const IPV6_LEN: usize = 40;
// ICMPv6 RS header (8 bytes) + Source Link-Layer Address option (8 bytes)
const RS_PAYLOAD_LEN: usize = 16;
pub(super) const SOLICIT_FRAME_LEN: usize = 14 + IPV6_LEN + RS_PAYLOAD_LEN;
const ALL_ROUTERS_MAC: [u8; 6] = [0x33, 0x33, 0x00, 0x00, 0x00, 0x02];
const ALL_NODES_MAC: [u8; 6] = [0x33, 0x33, 0x00, 0x00, 0x00, 0x01];
const ALL_ROUTERS_IP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
const ALL_NODES_IP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
const RA_FIXED_LEN: usize = 16;
const MAX_PREFIXES: usize = 16;
const MAX_RDNSS: usize = 16;
const MAX_OPTIONS: usize = 64;

pub(super) fn solicitation(
    source_mac: MacAddress,
    source_ip: Ipv6Addr,
) -> Result<[u8; SOLICIT_FRAME_LEN], RouterPlanError> {
    let message = Icmpv6Repr::Ndisc(NdiscRepr::RouterSolicit {
        lladdr: Some(RawHardwareAddress::from_bytes(source_mac.as_bytes())),
    });
    let header = Ipv6Repr {
        src_addr: source_ip,
        dst_addr: ALL_ROUTERS_IP,
        next_header: IpProtocol::Icmpv6,
        payload_len: RS_PAYLOAD_LEN,
        hop_limit: 255,
    };
    let mut payload = [0_u8; IPV6_LEN + RS_PAYLOAD_LEN];
    let mut ipv6 = Ipv6Packet::new_unchecked(&mut payload[..]);
    header.emit(&mut ipv6);
    let mut icmp = Icmpv6Packet::new_unchecked(ipv6.payload_mut());
    message.emit(
        &source_ip,
        &ALL_ROUTERS_IP,
        &mut icmp,
        &ChecksumCapabilities::default(),
    );
    let ethernet = EthernetFrame {
        destination: ALL_ROUTERS_MAC,
        source: source_mac.bytes(),
        vlan_tags: l2_core::VlanTags::new(),
        field: FrameField::EtherType(0x86dd),
        payload: &payload,
        padding: &[],
    };
    let mut frame = [0_u8; SOLICIT_FRAME_LEN];
    l2_core::encode(&ethernet, &mut frame).map_err(RouterPlanError::Encode)?;
    Ok(frame)
}

pub(super) fn advertisement(probe: &RouterProbe, bytes: &[u8]) -> Option<RouterAdvertisement> {
    let ethernet = l2_core::decode(bytes).ok()?;
    if !ethernet.vlan_tags.is_empty()
        || ethernet.field != FrameField::EtherType(0x86dd)
        || (ethernet.destination != probe.source_mac.bytes()
            && ethernet.destination != ALL_NODES_MAC)
    {
        return None;
    }
    let ethernet_mac = MacAddress::new(ethernet.source).ok()?;
    let ip = Ipv6Packet::new_checked(ethernet.payload).ok()?;
    if ip.version() != 6
        || ip.next_header() != IpProtocol::Icmpv6
        || ip.hop_limit() != 255
        || !ip.src_addr().is_unicast_link_local()
        || (ip.dst_addr() != probe.source_ip && ip.dst_addr() != ALL_NODES_IP)
    {
        return None;
    }
    let icmp_bytes = ip.payload();
    let icmp = Icmpv6Packet::new_checked(icmp_bytes).ok()?;
    if icmp.msg_type() != Icmpv6Message::RouterAdvert
        || icmp.msg_code() != 0
        || !icmp.verify_checksum(&ip.src_addr(), &ip.dst_addr())
    {
        return None;
    }
    let fixed = icmp_bytes.get(..RA_FIXED_LEN)?;
    let cur_hop_limit = *fixed.get(4)?;
    let flags = *fixed.get(5)?;
    let router_lifetime_secs = u16::from_be_bytes([*fixed.get(6)?, *fixed.get(7)?]);
    let options = icmp_bytes.get(RA_FIXED_LEN..)?;
    let parsed = parse_options(options)?;
    Some(RouterAdvertisement {
        ethernet_mac,
        source_ip: ip.src_addr(),
        cur_hop_limit,
        managed: flags & 0x80 != 0,
        other: flags & 0x40 != 0,
        preference: decode_preference(flags),
        router_lifetime_secs,
        source_lladdr: parsed.source_lladdr,
        prefixes: parsed.prefixes,
        rdnss: parsed.rdnss,
    })
}

const fn decode_preference(flags: u8) -> RouterPreference {
    match (flags >> 3) & 0x03 {
        0b01 => RouterPreference::High,
        0b00 => RouterPreference::Medium,
        0b11 => RouterPreference::Low,
        _ => RouterPreference::Reserved,
    }
}

struct ParsedOptions {
    source_lladdr: Option<MacAddress>,
    prefixes: Vec<AdvertisedPrefix>,
    rdnss: Vec<Ipv6Addr>,
}

fn parse_options(mut remaining: &[u8]) -> Option<ParsedOptions> {
    let mut parsed = ParsedOptions {
        source_lladdr: None,
        prefixes: Vec::new(),
        rdnss: Vec::new(),
    };
    let mut count = 0_usize;
    while !remaining.is_empty() {
        if count == MAX_OPTIONS {
            return None;
        }
        count += 1;
        let opt_type = *remaining.first()?;
        let opt_units = usize::from(*remaining.get(1)?);
        if opt_units == 0 {
            return None;
        }
        let opt_len = opt_units.checked_mul(8)?;
        let (opt_bytes, rest) = remaining.split_at_checked(opt_len)?;
        apply_option(opt_type, opt_bytes, &mut parsed)?;
        remaining = rest;
    }
    Some(parsed)
}

fn apply_option(opt_type: u8, bytes: &[u8], parsed: &mut ParsedOptions) -> Option<()> {
    match opt_type {
        // Source Link-Layer Address (RFC 4861 Section 4.6.1)
        1 => {
            if bytes.len() != 8 || parsed.source_lladdr.is_some() {
                return None;
            }
            let mac: [u8; 6] = bytes.get(2..8)?.try_into().ok()?;
            parsed.source_lladdr = Some(MacAddress::new(mac).ok()?);
        }
        // Prefix Information (RFC 4861 Section 4.6.2)
        3 => {
            if bytes.len() != 32 {
                return None;
            }
            if parsed.prefixes.len() < MAX_PREFIXES {
                let prefix_len = *bytes.get(2)?;
                let pflags = *bytes.get(3)?;
                let valid_lifetime_secs = u32::from_be_bytes(bytes.get(4..8)?.try_into().ok()?);
                let preferred_lifetime_secs =
                    u32::from_be_bytes(bytes.get(8..12)?.try_into().ok()?);
                let octets: [u8; 16] = bytes.get(16..32)?.try_into().ok()?;
                parsed.prefixes.push(AdvertisedPrefix {
                    prefix: Ipv6Addr::from(octets),
                    prefix_len,
                    on_link: pflags & 0x80 != 0,
                    autonomous: pflags & 0x40 != 0,
                    valid_lifetime_secs,
                    preferred_lifetime_secs,
                });
            }
        }
        // Recursive DNS Server (RFC 8106 Section 5.1)
        25 => {
            let addrs = bytes.get(8..)?;
            let (chunks, remainder) = addrs.as_chunks::<16>();
            if !remainder.is_empty() {
                return None;
            }
            for &octets in chunks {
                if parsed.rdnss.len() == MAX_RDNSS {
                    break;
                }
                parsed.rdnss.push(Ipv6Addr::from(octets));
            }
        }
        _ => {}
    }
    Some(())
}
