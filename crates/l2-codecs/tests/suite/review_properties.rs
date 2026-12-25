//! Repeatable projection checks over synthetic saved bytes

use l2_capture::LinkType;
use l2_codecs::{passive, review::fields};
use std::collections::BTreeMap;

#[test]
fn label_depth_is_independent_of_link_identity_and_padding() {
    // Vary addresses, interface index, label IDs and trailing bytes together
    for id in [0, 37, 255] {
        let ethernet = [&[id; 12][..], &[0x88, 0x47]].concat();
        let sll = [&[0, 0, 0, 1, 0, 8][..], &[id; 8], &[0x88, 0x47]].concat();
        let sll2 = [&[0x88, 0x47, 0, 0][..], &[id; 4], &[0, 1, 0, 8], &[id; 8]].concat();
        for (link, header) in [
            (LinkType::Ethernet, ethernet),
            (LinkType::LinuxSll, sll),
            (LinkType::LinuxSll2, sll2),
        ] {
            let mut bytes = header;
            for depth in 1..=33 {
                bytes.extend([id, id, (id & 0xf0) | 6, 64]);
                // No complete stack exists until the last label has its bottom bit set
                assert!(fields(link, &bytes).is_empty());
                let mut complete = bytes.clone();
                if let Some([_, _, bits, _]) = complete.last_chunk_mut::<4>() {
                    *bits |= 1;
                }
                complete.extend([id; 8]);
                let expected = if depth <= 32 {
                    BTreeMap::from([
                        ("mpls.stack_depth", depth),
                        ("mpls.top_tc", 3),
                        ("mpls.top_ttl", 64),
                        ("mpls.top_bos", u64::from(depth == 1)),
                        ("mpls.bottom_tc", 3),
                        ("mpls.bottom_ttl", 64),
                        ("mpls.min_ttl", 64),
                    ])
                } else {
                    BTreeMap::new()
                };
                assert_eq!(fields(link, &complete), expected, "{link:?} depth {depth}");
            }
        }
    }
}

#[test]
fn tagged_prefixes_never_expose_partial_or_private_fields() {
    for id in [1, 71, 254] {
        let bytes = [
            &[id; 12][..],
            &[0x81, 0, 0xb0, id, 0x88, 0x47],
            &[id, id, 5, 32],
        ]
        .concat();
        let mut expected = BTreeMap::new();
        for len in 0..=bytes.len() {
            // A complete tag needs the following type, even when the body is missing
            match len {
                18 => expected.extend([
                    ("vlan.outer.tpid", 0x8100),
                    ("vlan.depth", 1),
                    ("vlan.priority_count", 0),
                    ("vlan.outer.priority_tagged", 0),
                    ("vlan.outer.pcp", 5),
                    ("vlan.outer.dei", 1),
                ]),
                22 => expected.extend([
                    ("mpls.stack_depth", 1),
                    ("mpls.top_tc", 2),
                    ("mpls.top_ttl", 32),
                    ("mpls.top_bos", 1),
                    ("mpls.bottom_tc", 2),
                    ("mpls.bottom_ttl", 32),
                    ("mpls.min_ttl", 32),
                ]),
                _ => {}
            }
            let prefix = bytes.split_at(len).0;
            assert_eq!(fields(LinkType::Ethernet, prefix), expected, "prefix {len}");
            assert!(fields(LinkType::Ieee80211, prefix).is_empty());
        }
    }
}

#[test]
fn saved_dns_stays_within_the_ip_envelope() -> Result<(), &'static str> {
    let bytes = [
        &[0; 12][..],
        &[8, 0],
        &[0x45, 0, 0, 40, 0, 0, 0, 0, 64, 17],
        &[0; 10],
        &[0, 53, 0, 80, 0, 20, 0, 0],
        &[0; 12],
        &[255; 4],
    ]
    .concat();
    let frame = l2_core::decode(&bytes).map_err(|_| "expected synthetic Ethernet frame")?;
    let ip = passive::ip_packet(&frame).ok_or("expected complete IP envelope")?;
    assert_eq!(ip.trailing_bytes.len(), 4);
    assert!(matches!(
        passive::dns::udp_message(ip),
        Some(passive::dns::DnsDecoding::Decoded { .. })
    ));
    assert!(fields(LinkType::Ethernet, &bytes).is_empty());
    Ok(())
}
