use std::error::Error;
use std::net::{Ipv4Addr, Ipv6Addr};

use l2_codecs::checksum::{
    VrrpChecksumScope, cdp_checksum, icmpv6, ipv4_header, ipv4_pseudo_checksum,
    ipv6_pseudo_checksum, ones_complement, udp_ipv4, verify_cdp_checksum, verify_icmpv6,
    verify_ipv4_header, verify_ones_complement, verify_udp_ipv4, verify_vrrp_v2_checksum,
    verify_vrrp_v3_checksum, vrrp_v2_checksum, vrrp_v3_checksum,
};

fn hex(value: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| Ok(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?))
        .collect()
}

#[test]
fn ones_complement_matches_rfc1071_and_handles_odd_lengths() -> Result<(), Box<dyn Error>> {
    // RFC 1071 section 3 worked example: sum folds to 0xddf2, complement is 0x220d
    let sample = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
    let checksum = ones_complement(&sample);
    assert_eq!(checksum, 0x220d);

    let mut with_checksum = sample.to_vec();
    with_checksum.extend_from_slice(&checksum.to_be_bytes());
    assert!(verify_ones_complement(&with_checksum));

    // Flip one bit and verify rejection
    *with_checksum.last_mut().ok_or("missing byte")? ^= 0x01;
    assert!(!verify_ones_complement(&with_checksum));

    // Odd-length buffer pads trailing octet on the right with zero
    let mut odd = vec![0x12, 0x34, 0x00, 0x00, 0xab];
    let odd_sum = ones_complement(&odd);
    odd.get_mut(2..4)
        .ok_or("missing checksum slot")?
        .copy_from_slice(&odd_sum.to_be_bytes());
    assert!(verify_ones_complement(&odd));
    assert!(!verify_ones_complement(&[]));
    Ok(())
}

#[test]
fn ipv4_header_checksum_recalculates_over_stale_checksum() -> Result<(), Box<dyn Error>> {
    // Standard 20-byte IPv4 header vector with embedded checksum 0xb861
    let mut header = hex("45000073000040004011b861c0a80001c0a800c7")?;
    assert_eq!(ipv4_header(&header), Some(0xb861));
    assert!(verify_ipv4_header(&header));

    // Mutate TTL without zeroing the old checksum first and recalculate
    *header.get_mut(8).ok_or("missing ttl")? = 0x3f;
    assert!(!verify_ipv4_header(&header));
    let recalculated = ipv4_header(&header).ok_or("missing ipv4 checksum")?;
    assert_eq!(recalculated, 0xb961);
    header
        .get_mut(10..12)
        .ok_or("missing checksum slot")?
        .copy_from_slice(&recalculated.to_be_bytes());
    assert!(verify_ipv4_header(&header));

    // 24-byte header with 4 bytes of options is accepted; invalid lengths are rejected
    let mut with_options = header;
    with_options.extend_from_slice(&[0x01, 0x01, 0x01, 0x01]);
    let opt_sum = ipv4_header(&with_options).ok_or("missing options checksum")?;
    with_options
        .get_mut(10..12)
        .ok_or("missing checksum slot")?
        .copy_from_slice(&opt_sum.to_be_bytes());
    assert!(verify_ipv4_header(&with_options));

    for bad_len in [0, 19, 21, 64] {
        let invalid = vec![0_u8; bad_len];
        assert_eq!(ipv4_header(&invalid), None);
        assert!(!verify_ipv4_header(&invalid));
    }
    Ok(())
}

#[test]
fn udp_ipv4_checksum_recalculates_and_maps_zero_to_ffff() -> Result<(), Box<dyn Error>> {
    let src = Ipv4Addr::new(192, 0, 2, 1);
    let dst = Ipv4Addr::new(224, 0, 0, 2);
    // 8-byte UDP header + 5-byte odd payload
    let mut udp = vec![
        0x07, 0xc1, 0x07, 0xc1, 0x00, 0x0d, 0xde, 0xad, 1, 2, 3, 4, 5,
    ];
    let checksum = udp_ipv4(src, dst, &udp).ok_or("missing udp checksum")?;
    udp.get_mut(6..8)
        .ok_or("missing checksum slot")?
        .copy_from_slice(&checksum.to_be_bytes());
    assert!(verify_udp_ipv4(src, dst, &udp));
    assert!(!verify_udp_ipv4(src, Ipv4Addr::new(224, 0, 0, 3), &udp));

    // Mutate payload with stale checksum present and verify recalculation
    *udp.last_mut().ok_or("missing payload byte")? ^= 0xff;
    assert!(!verify_udp_ipv4(src, dst, &udp));
    let updated = udp_ipv4(src, dst, &udp).ok_or("missing updated udp checksum")?;
    udp.get_mut(6..8)
        .ok_or("missing checksum slot")?
        .copy_from_slice(&updated.to_be_bytes());
    assert!(verify_udp_ipv4(src, dst, &udp));

    // Craft a UDP datagram whose raw ones-complement checksum is 0x0000 -> must emit 0xffff
    let mut zero_case = vec![0, 0, 0, 0, 0, 10, 0, 0, 0, 0];
    let complement = ipv4_pseudo_checksum(src, dst, 17, &zero_case).ok_or("missing pseudo")?;
    zero_case
        .get_mut(8..10)
        .ok_or("missing payload word")?
        .copy_from_slice(&complement.to_be_bytes());
    assert_eq!(udp_ipv4(src, dst, &zero_case), Some(0xffff));
    zero_case
        .get_mut(6..8)
        .ok_or("missing checksum slot")?
        .copy_from_slice(&0xffff_u16.to_be_bytes());
    assert!(verify_udp_ipv4(src, dst, &zero_case));

    // Zero checksum field is rejected by verify_udp_ipv4, as are short packets
    zero_case
        .get_mut(6..8)
        .ok_or("missing checksum slot")?
        .copy_from_slice(&[0, 0]);
    assert!(!verify_udp_ipv4(src, dst, &zero_case));
    assert_eq!(udp_ipv4(src, dst, &[0; 7]), None);
    assert!(!verify_udp_ipv4(src, dst, &[0; 7]));
    assert_eq!(ipv4_pseudo_checksum(src, dst, 17, &vec![0; 65_536]), None);
    Ok(())
}

#[test]
fn icmpv6_and_ipv6_pseudo_checksum_round_trip() -> Result<(), Box<dyn Error>> {
    let src = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let dst = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
    // ICMPv6 Neighbor Advertisement header + target address (24 bytes)
    let mut packet = vec![0_u8; 24];
    packet
        .get_mut(..4)
        .ok_or("missing header")?
        .copy_from_slice(&[136, 0, 0xaa, 0xbb]);
    packet
        .get_mut(8..24)
        .ok_or("missing target")?
        .copy_from_slice(&src.octets());

    let checksum = icmpv6(src, dst, &packet).ok_or("missing icmpv6 checksum")?;
    packet
        .get_mut(2..4)
        .ok_or("missing checksum slot")?
        .copy_from_slice(&checksum.to_be_bytes());
    assert!(verify_icmpv6(src, dst, &packet));
    assert_eq!(ipv6_pseudo_checksum(src, dst, 58, &packet), Some(0));

    // Wrong destination address or flipped byte fails verification
    let other_dst = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
    assert!(!verify_icmpv6(src, other_dst, &packet));
    *packet.last_mut().ok_or("missing byte")? ^= 1;
    assert!(!verify_icmpv6(src, dst, &packet));

    assert_eq!(icmpv6(src, dst, &[136, 0, 0]), None);
    assert!(!verify_icmpv6(src, dst, &[136, 0, 0]));
    Ok(())
}

#[test]
fn cdp_checksum_matches_wireshark_odd_signed_boundary_vectors() -> Result<(), Box<dyn Error>> {
    for (packet_hex, expected) in [
        ("02789894000100066465000300057f", 0x9894_u16),
        ("027899930001000664650003000580", 0x9993_u16),
        ("027899920001000664650003000581", 0x9992_u16),
        ("0278991400010006646500030005ff", 0x9914_u16),
    ] {
        let mut packet = hex(packet_hex)?;
        assert!(verify_cdp_checksum(&packet));
        assert_eq!(cdp_checksum(&packet), Some(expected));
        // Stale checksum bytes must be ignored during recalculation
        packet
            .get_mut(2..4)
            .ok_or("missing checksum slot")?
            .copy_from_slice(&[0xde, 0xad]);
        assert!(!verify_cdp_checksum(&packet));
        assert_eq!(cdp_checksum(&packet), Some(expected));
    }
    assert_eq!(cdp_checksum(&[2, 120, 0]), None);
    assert!(!verify_cdp_checksum(&[2, 120, 0]));
    Ok(())
}

#[test]
fn vrrp_v2_and_v3_checksums_follow_rfc3768_and_rfc9568() -> Result<(), Box<dyn Error>> {
    // VRRPv2 (RFC 3768): message-only checksum over header + IPv4 + auth tail
    let mut v2 = vec![
        0x21, 10, 100, 1, 0, 1, 0xaa, 0xbb, 192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let v2_sum = vrrp_v2_checksum(&v2).ok_or("missing v2 checksum")?;
    v2.get_mut(6..8)
        .ok_or("missing v2 slot")?
        .copy_from_slice(&v2_sum.to_be_bytes());
    assert!(verify_vrrp_v2_checksum(&v2));
    *v2.get_mut(2).ok_or("missing priority")? = 200;
    assert!(!verify_vrrp_v2_checksum(&v2));

    // VRRPv3 IPv4 (RFC 9568): message-only checksum without IPv4 pseudo-header
    let mut v3_v4 = vec![0x31, 42, 110, 1, 0, 100, 0, 0, 192, 0, 2, 254];
    let v3_v4_sum =
        vrrp_v3_checksum(&v3_v4, VrrpChecksumScope::Ipv4).ok_or("missing v3 v4 checksum")?;
    v3_v4
        .get_mut(6..8)
        .ok_or("missing v3 v4 slot")?
        .copy_from_slice(&v3_v4_sum.to_be_bytes());
    assert!(verify_vrrp_v3_checksum(&v3_v4, VrrpChecksumScope::Ipv4));
    // Replacing checksum with a pseudo-header checksum must fail RFC 9568 IPv4 verification
    v3_v4
        .get_mut(6..8)
        .ok_or("missing v3 v4 slot")?
        .copy_from_slice(&[0, 0]);
    let pseudo_bad = ipv4_pseudo_checksum(
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(224, 0, 0, 18),
        112,
        &v3_v4,
    )
    .ok_or("missing pseudo checksum")?;
    v3_v4
        .get_mut(6..8)
        .ok_or("missing v3 v4 slot")?
        .copy_from_slice(&pseudo_bad.to_be_bytes());
    assert!(!verify_vrrp_v3_checksum(&v3_v4, VrrpChecksumScope::Ipv4));

    // VRRPv3 IPv6 (RFC 9568): includes IPv6 pseudo-header with next header 112
    let src = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let dst = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x12);
    let scope = VrrpChecksumScope::Ipv6 { src, dst };
    let mut v3_v6 = vec![0x31, 7, 150, 1, 0, 100, 0, 0];
    v3_v6.extend_from_slice(&Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 254).octets());
    let v3_v6_sum = vrrp_v3_checksum(&v3_v6, scope).ok_or("missing v3 v6 checksum")?;
    v3_v6
        .get_mut(6..8)
        .ok_or("missing v3 v6 slot")?
        .copy_from_slice(&v3_v6_sum.to_be_bytes());
    assert!(verify_vrrp_v3_checksum(&v3_v6, scope));
    assert!(!verify_vrrp_v3_checksum(
        &v3_v6,
        VrrpChecksumScope::Ipv6 {
            src: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
            dst,
        }
    ));

    assert_eq!(vrrp_v2_checksum(&[0; 7]), None);
    assert!(!verify_vrrp_v2_checksum(&[0; 7]));
    assert_eq!(vrrp_v3_checksum(&[0; 7], VrrpChecksumScope::Ipv4), None);
    assert!(!verify_vrrp_v3_checksum(&[0; 7], VrrpChecksumScope::Ipv4));
    Ok(())
}

#[test]
fn large_inputs_preserve_end_around_carries_without_u32_overflow() -> Result<(), Box<dyn Error>> {
    // 131,076 bytes of 0xff exceeds u32::MAX if summed without folding (65,538 * 0xffff)
    let large_even = vec![0xff_u8; 131_076];
    assert_eq!(ones_complement(&large_even), 0x0000);
    assert!(verify_ones_complement(&large_even));

    // Odd-length boundary: 65,538 words of 0xffff plus trailing 0xff00 -> fold 0xff00 -> !0x00ff
    let large_odd = vec![0xff_u8; 131_077];
    assert_eq!(ones_complement(&large_odd), 0x00ff);

    // Embedded checksum recalculation across sum_words_skipping and sum_cdp_words on large slices
    let mut large_cdp = vec![0xff_u8; 131_077];
    let cdp_sum = cdp_checksum(&large_cdp).ok_or("missing large cdp checksum")?;
    large_cdp
        .get_mut(2..4)
        .ok_or("missing cdp checksum slot")?
        .copy_from_slice(&cdp_sum.to_be_bytes());
    assert!(verify_cdp_checksum(&large_cdp));

    let mut large_vrrp = vec![0xff_u8; 131_076];
    let vrrp_sum = vrrp_v2_checksum(&large_vrrp).ok_or("missing large vrrp checksum")?;
    assert_eq!(vrrp_sum, 0x0000);
    large_vrrp
        .get_mut(6..8)
        .ok_or("missing vrrp checksum slot")?
        .copy_from_slice(&vrrp_sum.to_be_bytes());
    assert!(verify_vrrp_v2_checksum(&large_vrrp));
    Ok(())
}
