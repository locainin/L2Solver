//! Distinguish missing capture bytes from a packet ending exactly at its stated length
use l2_codecs::passive::{
    FingerprintStatus, Protocol, fingerprint, ip_header_from_payload,
    truncated_tcp_tuple_from_payload,
};
use l2_core::{EthernetFrame, FrameField};
use std::error::Error;

fn status(kind: u16, payload: &[u8]) -> Option<(Protocol, FingerprintStatus)> {
    fingerprint(&EthernetFrame {
        destination: [0; 6],
        source: [0; 6],
        vlan_tags: l2_core::VlanTags::new(),
        field: FrameField::EtherType(kind),
        payload,
        padding: &[],
    })
    .map(|item| (item.protocol, item.status))
}

#[test]
fn ipv4_header_partial_tcp() -> Result<(), Box<dyn Error>> {
    let mut packet = vec![
        0x45, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2,
    ];
    let header = ip_header_from_payload(0x0800, &packet).ok_or("missing header")?;
    assert_eq!((header.header_len, header.total_len), (20, 20));
    packet.extend([0x12, 0x34, 0, 80]);
    for (total, expected) in [(39, None), (40, Some((0x1234, 80)))] {
        *packet.get_mut(3).ok_or("missing length")? = total;
        assert_eq!(
            truncated_tcp_tuple_from_payload(0x0800, &packet).map(|(_, ports)| ports),
            expected
        );
    }
    Ok(())
}

#[test]
fn exact_ipv4_payloads() -> Result<(), Box<dyn Error>> {
    for (number, protocol, body) in [
        (2, Protocol::Igmp, &[0x11, 0, 0, 0, 0, 0, 0, 0][..]),
        (
            112,
            Protocol::Vrrp,
            &[0x31, 1, 100, 1, 0, 100, 0, 0, 192, 0, 2, 1],
        ),
        (
            17,
            Protocol::Mdns,
            &[
                0x14, 0xe9, 0x14, 0xe9, 0, 20, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        ),
    ] {
        let length = u8::try_from(20 + body.len())?;
        let mut packet = vec![
            0x45, 0, 0, length, 0, 0, 0, 0, 64, number, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2,
        ];
        packet.extend(body);
        assert_eq!(
            status(0x0800, &packet),
            Some((protocol, FingerprintStatus::Observed))
        );
        *packet.get_mut(3).ok_or("missing length")? = length + 1;
        assert_eq!(
            status(0x0800, &packet),
            Some((protocol, FingerprintStatus::Truncated))
        );
    }
    Ok(())
}

#[test]
fn exact_ra_length() {
    let mut packet = vec![0x60, 0, 0, 0, 0, 16, 58, 255];
    packet.resize(40, 0);
    packet.push(134);
    packet.resize(56, 0);
    assert_eq!(
        status(0x86dd, &packet),
        Some((Protocol::Ipv6Ra, FingerprintStatus::Observed))
    );
    packet.pop();
    assert_eq!(
        status(0x86dd, &packet),
        Some((Protocol::Ipv6Ra, FingerprintStatus::Truncated))
    );
}

#[test]
fn vrrp_version_bounds() {
    use l2_codecs::passive::{RedundancyVersion, redundancy_version};

    for (flags, total, expected) in [
        (0, 32, Some(RedundancyVersion::VrrpV2)),
        (0x20, 32, None),
        (0, 31, None),
        (0, 33, None),
    ] {
        // The last address byte must be inside the declared IP packet
        let packet = [
            &[0x45, 0, 0, total, 0, 0, flags, 0, 255, 112][..],
            &[0; 10],
            &[0x21, 1, 100, 1, 0, 1, 0, 0, 192, 0, 2, 1],
        ]
        .concat();
        assert_eq!(redundancy_version(0x0800, &packet), expected);
    }
    for (first, expected) in [(0x31, Some(RedundancyVersion::VrrpV3)), (0x21, None)] {
        let packet = [
            &[0x60, 0, 0, 0, 0, 24, 112, 255][..],
            &[0; 32],
            &[first, 1, 100, 1, 0, 100, 0, 0],
            &[0; 16],
        ]
        .concat();
        assert_eq!(redundancy_version(0x86dd, &packet), expected);
    }
}

#[test]
fn hsrp_version_bounds() {
    use l2_codecs::passive::{RedundancyVersion, redundancy_version};

    // One padding byte outside IP is harmless, but a byte inside IP after UDP is ambiguous
    for (total, port, expected) in [
        (48, 1985_u16, Some(RedundancyVersion::HsrpV1)),
        (49, 1985, None),
        (48, 1986, None),
    ] {
        let packet = [
            &[0x45, 0, 0, total, 0, 0, 0, 0, 1, 17][..],
            &[0; 10],
            &1985_u16.to_be_bytes(),
            &port.to_be_bytes(),
            &[0, 28, 0, 0],
            &[0; 20],
            &[99],
        ]
        .concat();
        assert_eq!(redundancy_version(0x0800, &packet), expected);
    }
    for (family, expected) in [(6, Some(RedundancyVersion::HsrpV2)), (4, None)] {
        let packet = [
            &[0x60, 0, 0, 0, 0, 50, 17, 1][..],
            &[0; 32],
            &2029_u16.to_be_bytes(),
            &2029_u16.to_be_bytes(),
            &[0, 50, 0, 0],
            &[1, 40, 2, 0, 6, family],
            &[0; 36],
        ]
        .concat();
        assert_eq!(redundancy_version(0x86dd, &packet), expected);
    }
}

fn check_membership(
    protocol: Protocol,
    body: &[u8],
    expected: FingerprintStatus,
) -> Result<(), Box<dyn Error>> {
    let len = u16::try_from(body.len())?;
    let result = if protocol == Protocol::Igmp {
        status(
            0x0800,
            &[
                &[0x45, 0][..],
                &(20 + len).to_be_bytes(),
                &[0, 0, 0, 0, 1, 2],
                &[0; 10],
                body,
            ]
            .concat(),
        )
    } else {
        status(
            0x86dd,
            &[
                &[0x60, 0, 0, 0][..],
                &len.to_be_bytes(),
                &[58, 1],
                &[0; 32],
                body,
            ]
            .concat(),
        )
    };
    assert_eq!(result, Some((protocol, expected)), "length {len}");
    Ok(())
}

#[test]
fn membership_report_bounds() -> Result<(), Box<dyn Error>> {
    use FingerprintStatus::{Malformed, Observed, Truncated, Unsupported};

    for (kind, protocol, width) in [(0x22, Protocol::Igmp, 4), (143, Protocol::Mld, 16)] {
        // Group and source addresses vary in width, auxiliary words always occupy four bytes
        let mut report = vec![kind, 0, 0, 0, 0, 0, 0, 2, 1, 1, 0, 1];
        report.extend(vec![0xaa; 2 * width]);
        report.extend([0xbb; 4]);
        for field in [6, 0, 0, 0] {
            check_membership(protocol, &report, Truncated)?;
            report.push(field);
        }
        report.extend(vec![0; width]);
        check_membership(protocol, &report, Observed)?;
        report.push(0);
        check_membership(protocol, &report, Malformed)?;

        let mut record = vec![1, 0, 0, 0];
        record.resize(4 + width, 0);
        let mut full = vec![kind, 0, 0, 0, 0, 0, 1, 0];
        full.extend(record.repeat(256));
        check_membership(protocol, &full, Observed)?;
        check_membership(protocol, &[kind, 0, 0, 0, 0, 0, 1, 1], Unsupported)?;
    }
    Ok(())
}

#[test]
fn legacy_igmp_bounds() -> Result<(), Box<dyn Error>> {
    use FingerprintStatus::{Malformed, Observed, Truncated};

    for kind in [0x12, 0x16, 0x17] {
        let mut message = vec![kind, 0, 0, 0, 224, 0, 0];
        check_membership(Protocol::Igmp, &message, Truncated)?;
        message.push(1);
        check_membership(Protocol::Igmp, &message, Observed)?;
        message.push(0);
        check_membership(Protocol::Igmp, &message, Malformed)?;
    }
    Ok(())
}

#[test]
fn membership_query_bounds() -> Result<(), Box<dyn Error>> {
    use FingerprintStatus::{Malformed, Observed, Truncated};

    // Both queries declare one source, but MLD permits trailing octets
    for (protocol, kind, fixed, width, trailing) in [
        (Protocol::Igmp, 0x11, 8, 4, Malformed),
        (Protocol::Mld, 130, 24, 16, Observed),
    ] {
        let mut query = vec![kind];
        query.resize(fixed, 0);
        check_membership(protocol, &query, Observed)?;
        query.extend([0, 0, 0]);
        check_membership(protocol, &query, Malformed)?;
        query.push(0);
        check_membership(protocol, &query, Observed)?;
        *query.last_mut().ok_or("missing source count")? = 1;
        query.resize(fixed + 4 + width - 1, 0);
        check_membership(protocol, &query, Truncated)?;
        query.push(1);
        check_membership(protocol, &query, Observed)?;
        query.push(99);
        check_membership(protocol, &query, trailing)?;
    }
    Ok(())
}

#[test]
fn truncated_igmpv3_and_fragmented_mldv2_queries_report_truncated() -> Result<(), Box<dyn Error>> {
    use FingerprintStatus::{Malformed, Truncated};

    // Snaplen-truncated 9..=11B IGMPv3 queries must be Truncated, not Malformed
    for len in 9..=11_usize {
        let query = vec![0x11; len];
        let mut packet = vec![
            0x45, 0, 0, 32, 0, 0, 0, 0, 1, 2, 0, 0, 192, 0, 2, 1, 224, 0, 0, 1,
        ];
        packet.extend_from_slice(&query);
        assert_eq!(status(0x0800, &packet), Some((Protocol::Igmp, Truncated)));

        // Complete IPv4 envelopes with 9..=11B IGMP queries remain Malformed
        *packet.get_mut(3).ok_or("missing total length")? = u8::try_from(20 + len)?;
        assert_eq!(status(0x0800, &packet), Some((Protocol::Igmp, Malformed)));
    }

    // Fragmented 25..=27B IPv6 MLDv2 first fragments must be Truncated, not Malformed
    for len in 25..=27_usize {
        let mut mld = vec![0_u8; len];
        *mld.first_mut().ok_or("missing mld type")? = 130;
        let payload_len = u16::try_from(8 + len)?;
        let packet = [
            &[0x60, 0, 0, 0][..],
            &payload_len.to_be_bytes(),
            &[44, 1],
            &[0; 32],
            // Fragment header: next=58 (ICMPv6), offset=0, M=1
            &[58, 0, 0, 1, 0, 0, 0, 7],
            &mld,
        ]
        .concat();
        assert_eq!(status(0x86dd, &packet), Some((Protocol::Mld, Truncated)));
    }
    Ok(())
}

#[test]
fn empty_ipv6_hsrp_and_misaligned_mka_icv_indicator_classify_accurately() {
    use FingerprintStatus::{Malformed, Observed, Truncated, Unsupported};

    // Empty UDP payload on IPv6 HSRP port 2029 must be Truncated rather than Unsupported
    let empty_hsrp_v6 = [
        &[0x60, 0, 0, 0, 0, 8, 17, 1][..],
        &[0; 32],
        &2029_u16.to_be_bytes(),
        &2029_u16.to_be_bytes(),
        &[0, 8, 0, 0],
    ]
    .concat();
    assert_eq!(
        status(0x86dd, &empty_hsrp_v6),
        Some((Protocol::Hsrp, Truncated))
    );

    // Misaligned ICV Indicator body lengths (13..=15) must be Malformed, not Unsupported
    let make_mka = |icv_len: u8, icv_bytes: usize| {
        let mut body = vec![3, 0, 0, 28];
        body.resize(32, 0x11);
        body.extend_from_slice(&[255, 0, 0, icv_len]);
        body.extend(std::iter::repeat_n(0xaa, icv_bytes));
        let len = u16::try_from(body.len()).unwrap_or_default();
        [&[3, 5][..], &len.to_be_bytes(), &body].concat()
    };
    for bad_len in [13_u8, 14, 15] {
        assert_eq!(
            status(0x888e, &make_mka(bad_len, 16)),
            Some((Protocol::Mka, Malformed))
        );
    }
    assert_eq!(
        status(0x888e, &make_mka(16, 16)),
        Some((Protocol::Mka, Observed))
    );
    assert_eq!(
        status(0x888e, &make_mka(32, 32)),
        Some((Protocol::Mka, Unsupported))
    );
}

#[test]
fn atomic_ipv6_fragment_header_followed_by_real_fragment_is_consistent()
-> Result<(), Box<dyn Error>> {
    use l2_codecs::passive::fragment_packet_from_payload;

    // Atomic Fragment Header (Next=44, offset=0, M=0) -> Real Fragment Header (Next=17, offset=0, M=1)
    let packet = [
        &[0x60, 0, 0, 0, 0, 24, 44, 64][..],
        &[0; 32],
        &[44, 0, 0, 0, 0, 0, 0, 1],             // atomic fragment header
        &[17, 0, 0, 1, 0x12, 0x34, 0x56, 0x78], // real fragment header
        &[1, 2, 3, 4, 5, 6, 7, 8],
    ]
    .concat();
    let header = ip_header_from_payload(0x86dd, &packet).ok_or("missing IPv6 header")?;
    assert!(header.fragmented);
    let fragment =
        fragment_packet_from_payload(0x86dd, &packet).ok_or("missing chained IPv6 fragment")?;
    assert_eq!(fragment.identification, 0x1234_5678);
    assert_eq!(fragment.protocol, 17);
    assert_eq!(fragment.offset, 0);
    assert!(fragment.more);
    assert_eq!(fragment.payload, &[1, 2, 3, 4, 5, 6, 7, 8]);
    Ok(())
}
