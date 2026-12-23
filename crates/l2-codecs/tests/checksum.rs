use std::error::Error;
use std::net::{Ipv4Addr, Ipv6Addr};

use l2_codecs::checksum::{
    VrrpChecksumScope, ipv4_pseudo_checksum, ipv6_pseudo_checksum, ones_complement_checksum,
    verify_cdp_checksum, verify_icmpv6, verify_ipv4_header, verify_ones_complement,
    verify_udp_ipv4, verify_vrrp_v2_checksum, verify_vrrp_v3_checksum,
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
fn ones_complement_and_ipv4_header_verification() -> Result<(), Box<dyn Error>> {
    // RFC 1071 section 3 worked example with embedded complement 0x220d
    let mut with_checksum = vec![0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7, 0x22, 0x0d];
    assert!(verify_ones_complement(&with_checksum));
    *with_checksum.last_mut().ok_or("missing byte")? ^= 0x01;
    assert!(!verify_ones_complement(&with_checksum));
    assert!(!verify_ones_complement(&[]));

    // Odd-length buffer and multi-chunk buffers crossing the 1 MiB fold boundary
    assert!(verify_ones_complement(&[0x12, 0x34, 0x42, 0xcb, 0xab]));
    assert!(verify_ones_complement(&vec![0xff_u8; 131_076]));
    assert!(verify_ones_complement(&vec![0xff_u8; 1_048_640]));
    let mut multi_chunk = vec![0xff_u8; 1_048_576 + 37];
    for (index, byte) in multi_chunk.iter_mut().enumerate().take(64) {
        *byte = u8::try_from(index * 3 + 1)?;
    }
    let mut expected = 0_u32;
    let (pairs, rem) = multi_chunk.as_chunks::<2>();
    for pair in pairs {
        expected += u32::from(u16::from_be_bytes(*pair));
        expected = (expected & 0xffff) + (expected >> 16);
    }
    if let [last] = rem {
        expected += u32::from(*last) << 8;
        expected = (expected & 0xffff) + (expected >> 16);
    }
    expected = (expected & 0xffff) + (expected >> 16);
    let [_, _, hi, lo] = expected.to_be_bytes();
    assert_eq!(
        ones_complement_checksum(&multi_chunk),
        !u16::from_be_bytes([hi, lo])
    );

    // Standard 20-byte IPv4 header vector with embedded checksum 0xb861
    let mut header = hex("45000073000040004011b861c0a80001c0a800c7")?;
    assert!(verify_ipv4_header(&header));
    *header.get_mut(8).ok_or("missing ttl")? = 0x3f;
    assert!(!verify_ipv4_header(&header));

    for bad_len in [0, 19, 21, 64] {
        assert!(!verify_ipv4_header(&vec![0_u8; bad_len]));
    }
    Ok(())
}

#[test]
fn udp_ipv4_and_icmpv6_verification() -> Result<(), Box<dyn Error>> {
    let src = Ipv4Addr::new(192, 0, 2, 1);
    let dst = Ipv4Addr::new(224, 0, 0, 2);
    let mut udp = vec![
        0x07, 0xc1, 0x07, 0xc1, 0x00, 0x0d, 0x00, 0x00, 1, 2, 3, 4, 5,
    ];
    let sum = ipv4_pseudo_checksum(src, dst, 17, &udp).ok_or("missing pseudo")?;
    udp.get_mut(6..8)
        .ok_or("missing slot")?
        .copy_from_slice(&sum.to_be_bytes());
    assert!(verify_udp_ipv4(src, dst, &udp));
    assert!(!verify_udp_ipv4(src, Ipv4Addr::new(224, 0, 0, 3), &udp));
    udp.get_mut(6..8)
        .ok_or("missing slot")?
        .copy_from_slice(&[0, 0]);
    assert!(!verify_udp_ipv4(src, dst, &udp));
    assert!(!verify_udp_ipv4(src, dst, &[0; 7]));
    assert_eq!(ipv4_pseudo_checksum(src, dst, 17, &vec![0; 65_536]), None);

    let src6 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let dst6 = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
    let mut icmp = vec![0_u8; 24];
    icmp.get_mut(..4)
        .ok_or("missing header")?
        .copy_from_slice(&[136, 0, 0, 0]);
    icmp.get_mut(8..24)
        .ok_or("missing target")?
        .copy_from_slice(&src6.octets());
    let sum6 = ipv6_pseudo_checksum(src6, dst6, 58, &icmp).ok_or("missing icmpv6 pseudo")?;
    icmp.get_mut(2..4)
        .ok_or("missing slot")?
        .copy_from_slice(&sum6.to_be_bytes());
    assert!(verify_icmpv6(src6, dst6, &icmp));
    assert_eq!(ipv6_pseudo_checksum(src6, dst6, 58, &icmp), Some(0));
    assert!(!verify_icmpv6(
        src6,
        Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2),
        &icmp
    ));
    assert!(!verify_icmpv6(src6, dst6, &[136, 0, 0]));
    Ok(())
}

#[test]
fn cdp_and_vrrp_checksum_verification() -> Result<(), Box<dyn Error>> {
    for packet_hex in [
        "02789894000100066465000300057f",
        "027899930001000664650003000580",
        "027899920001000664650003000581",
        "0278991400010006646500030005ff",
    ] {
        let mut packet = hex(packet_hex)?;
        assert!(verify_cdp_checksum(&packet));
        *packet.get_mut(2).ok_or("missing byte")? ^= 0xff;
        assert!(!verify_cdp_checksum(&packet));
    }
    assert!(!verify_cdp_checksum(&[2, 120, 0]));

    let mut v2 = vec![
        0x21, 10, 100, 1, 0, 1, 0x00, 0x00, 192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    // 0x210a + 0x6401 + 0x0001 + 0xc000 + 0x0201 = 0x1470d -> folded 0x470e -> !0x470e = 0xb8f1
    v2.get_mut(6..8)
        .ok_or("missing slot")?
        .copy_from_slice(&0xb8f1_u16.to_be_bytes());
    assert!(verify_vrrp_v2_checksum(&v2));
    *v2.get_mut(2).ok_or("missing priority")? = 200;
    assert!(!verify_vrrp_v2_checksum(&v2));
    assert!(!verify_vrrp_v2_checksum(&[0; 7]));

    let src = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let dst = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x12);
    let scope = VrrpChecksumScope::Ipv6 { src, dst };
    let mut v3_v6 = vec![0x31, 7, 150, 1, 0, 100, 0, 0];
    v3_v6.extend_from_slice(&Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 254).octets());
    let v3_sum = ipv6_pseudo_checksum(src, dst, 112, &v3_v6).ok_or("missing v3 pseudo")?;
    v3_v6
        .get_mut(6..8)
        .ok_or("missing slot")?
        .copy_from_slice(&v3_sum.to_be_bytes());
    assert!(verify_vrrp_v3_checksum(&v3_v6, scope));
    assert!(!verify_vrrp_v3_checksum(
        &v3_v6,
        VrrpChecksumScope::Ipv6 {
            src: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
            dst,
        }
    ));
    assert!(!verify_vrrp_v3_checksum(&[0; 7], VrrpChecksumScope::Ipv4));
    Ok(())
}

#[test]
fn minimum_checksum_scopes() {
    // The two loopback addresses, length and next header contribute 0x0040
    let local = Ipv6Addr::LOCALHOST;
    assert!(verify_icmpv6(local, local, &[0x80, 0, 0x7f, 0xbf]));
    assert!(!verify_icmpv6(local, local, &[0x80, 0, 0x7f]));
    // This only tests checksum scope, independent of protocol validity
    let scope = VrrpChecksumScope::Ipv4;
    assert!(verify_vrrp_v3_checksum(
        &[0x31, 1, 0, 0, 0, 0, 0xce, 0xfe],
        scope
    ));
    assert!(!verify_vrrp_v3_checksum(
        &[0xff, 0xff, 0, 0, 0, 0, 0],
        scope
    ));
}
