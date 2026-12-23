//! Decode and encode `GLBPv1` IPv4 multicast Hello frames

use std::net::Ipv4Addr;

use l2_codecs::decode_glbp_hello;
use l2_core::{EthernetFrame, FrameField};
use l2_onpath::MacAddress;
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, UdpPacket};

use super::{GlbpClaim, GlbpProbeError, GlbpProfile};

const DESTINATION_MAC: [u8; 6] = [1, 0, 0x5e, 0, 0, 0x66];
const DESTINATION_IP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 102);
const PORT: u16 = 3222;
const GLBP_LEN: usize = 40;
const UDP_LEN: usize = 8 + GLBP_LEN;
const IPV4_LEN: usize = 20 + UDP_LEN;
pub(super) const FRAME_LEN: usize = 14 + IPV4_LEN;

pub(super) enum Candidate {
    Claim(GlbpClaim),
    Malformed,
    Unmatched,
}

pub(super) fn classify(bytes: &[u8], selected_group: Option<u16>) -> Candidate {
    let Ok(frame) = l2_core::decode(bytes) else {
        return Candidate::Unmatched;
    };
    if frame.field != FrameField::EtherType(0x0800)
        || !frame.vlan_tags.is_empty()
        || frame.destination != DESTINATION_MAC
    {
        return Candidate::Unmatched;
    }
    let Ok(ip) = Ipv4Packet::new_checked(frame.payload) else {
        return Candidate::Malformed;
    };
    if ip.version() != 4 || ip.next_header() != IpProtocol::Udp || ip.dst_addr() != DESTINATION_IP {
        return Candidate::Unmatched;
    }
    // Separate GLBP (UDP/3222) from unrelated 224.0.0.102 traffic such as HSRPv2 (UDP/1985)
    if !ip.more_frags() && ip.frag_offset() == 0 {
        let Ok(udp) = UdpPacket::new_checked(ip.payload()) else {
            return Candidate::Malformed;
        };
        if udp.src_port() != PORT || udp.dst_port() != PORT {
            return Candidate::Unmatched;
        }
    }
    match decode_claim(&frame, &ip) {
        Some(claim) if selected_group.is_some_and(|group| claim.hello.group != group) => {
            Candidate::Unmatched
        }
        Some(claim) => Candidate::Claim(claim),
        None => Candidate::Malformed,
    }
}

fn decode_claim(frame: &EthernetFrame<'_>, ip: &Ipv4Packet<&[u8]>) -> Option<GlbpClaim> {
    let source_mac = MacAddress::new(frame.source).ok()?;
    // Reject fragmented, non-link-local TTL, or reserved-flag datagrams directly
    if ip.hop_limit() != 255
        || ip.more_frags()
        || ip.frag_offset() != 0
        || frame.payload.get(6).is_none_or(|flags| flags & 0x80 != 0)
        || !ip.verify_checksum()
        || crate::validate_ipv4_target(ip.src_addr()).is_err()
    {
        return None;
    }
    let udp = UdpPacket::new_checked(ip.payload()).ok()?;
    if udp.src_port() != PORT
        || udp.dst_port() != PORT
        || usize::from(udp.len()) != ip.payload().len()
        || udp.checksum() == 0
        || !udp.verify_checksum(
            &IpAddress::Ipv4(ip.src_addr()),
            &IpAddress::Ipv4(ip.dst_addr()),
        )
    {
        return None;
    }
    let hello = decode_glbp_hello(udp.payload()).ok()?;
    Some(GlbpClaim {
        source_mac,
        source_ip: ip.src_addr(),
        hello,
    })
}

pub(super) fn encode(
    source_mac: MacAddress,
    source_ip: Ipv4Addr,
    profile: GlbpProfile,
) -> Result<[u8; FRAME_LEN], GlbpProbeError> {
    let glbp = encode_glbp(source_mac, profile);
    crate::wire::encode_ipv4_udp_array::<FRAME_LEN>(
        DESTINATION_MAC,
        source_mac.bytes(),
        source_ip,
        DESTINATION_IP,
        255,
        PORT,
        PORT,
        &glbp,
    )
    .ok_or(GlbpProbeError::Encode)
}

fn encode_glbp(source_mac: MacAddress, profile: GlbpProfile) -> [u8; GLBP_LEN] {
    let mut glbp = [0_u8; GLBP_LEN];
    let [group_high, group_low] = profile.group().to_be_bytes();
    let [m0, m1, m2, m3, m4, m5] = source_mac.bytes();
    glbp[..12].copy_from_slice(&[1, 0, group_high, group_low, 0, 0, m0, m1, m2, m3, m4, m5]);
    let [h0, h1, h2, h3] = profile.hello_millis().to_be_bytes();
    let [d0, d1, d2, d3] = profile.hold_millis().to_be_bytes();
    let [r0, r1] = profile.redirect_seconds().to_be_bytes();
    let [f0, f1] = profile.forwarder_timeout_seconds().to_be_bytes();
    let [a, b, c, d] = profile.virtual_ip().octets();
    glbp[12..].copy_from_slice(&[
        1,
        28,
        0,
        profile.state().wire(),
        0,
        profile.priority(),
        0,
        0,
        h0,
        h1,
        h2,
        h3,
        d0,
        d1,
        d2,
        d3,
        r0,
        r1,
        f0,
        f1,
        0,
        0,
        1,
        4,
        a,
        b,
        c,
        d,
    ]);
    glbp
}
