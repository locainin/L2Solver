//! Synthetic saved frame excerpts with opaque identities and padding

use l2_capture::LinkType;
use l2_codecs::review::fields;
use std::collections::BTreeMap;

type Fields = BTreeMap<&'static str, u64>;

fn ethernet(kind: u16, body: &[u8]) -> Fields {
    fields(
        LinkType::Ethernet,
        &[&[0; 12][..], &kind.to_be_bytes(), body].concat(),
    )
}

fn llc(parts: &[&[u8]]) -> Fields {
    let data = parts.concat();
    ethernet(u16::try_from(data.len()).unwrap_or_default(), &data)
}

const SNAP: &[u8] = &[0xaa, 0xaa, 3, 0, 0, 12];

#[test]
fn mst_records_require_complete_declared_blocks() {
    let common = &[0x42, 0x42, 3, 0, 0, 3, 2, 0x7c][..];
    let mst = llc(&[common, &[0; 31], &[0, 80], &[0; 63], &[17], &[0; 16]]);
    assert_eq!(mst.get("mstp.instance_count"), Some(&1));
    assert_eq!(mst.get("mstp.remaining_hops"), Some(&17));
    assert_eq!(mst.get("stp.flags"), Some(&124));
    for length in [63, 79, 81] {
        assert!(llc(&[common, &[0; 31], &[0, length], &[0; 80]]).is_empty());
    }
}

#[test]
fn pvst_variants_hide_originating_vlan() {
    for version in [0, 2] {
        let base = &[0, 0, version, version, 0x81][..];
        let trailer = &[0, 0, 0, 2, 0, 42][..];
        let result = llc(&[SNAP, &[1, 11], base, &[0; 31], trailer]);
        assert_eq!(result.get("pvst.version"), Some(&u64::from(version)));
        assert_eq!(result.get("pvst.origin_tlv"), Some(&1));
        assert!(!result.values().any(|&value| value == 42));
    }
    assert_eq!(
        llc(&[SNAP, &[1, 11, 0, 0, 0, 128]]).get("pvst.bpdu_type"),
        Some(&128)
    );
}

#[test]
fn med_skips_inventory_and_padding() {
    let data = &[
        2, 2, 7, 65, 4, 2, 7, 66, 6, 2, 0, 60, 254, 7, 0, 18, 187, 1, 0, 3, 2, 254, 8, 0, 18, 187,
        2, 1, 0, 0, 0, 254, 5, 0, 18, 187, 5, 42, 0, 0, 254, 4, 0, 18, 187, 2,
    ];
    assert_eq!(
        ethernet(0x88cc, data),
        Fields::from([
            ("lldp_med.capabilities", 3),
            ("lldp_med.device_class", 2),
            ("lldp_med.inventory_count", 1),
            ("lldp_med.max_priority", 0),
            ("lldp_med.max_dscp", 0),
            ("lldp_med.policy_count", 1)
        ])
    );
    assert!(ethernet(0x88cc, data.get(..39).unwrap_or_default()).is_empty());
}

#[test]
fn cdp_extensions_require_checksum() {
    let data = &[
        120, 0x63, 0x2e, 0, 1, 0, 5, 65, 0, 3, 0, 5, 66, 0, 11, 0, 5, 1, 0, 10, 0, 6, 0, 42, 0, 16,
        0, 6, 0, 1,
    ][..];
    let result = llc(&[SNAP, &[32, 0, 2], data]);
    assert_eq!(result.get("cdp.duplex"), Some(&1));
    assert_eq!(result.get("cdp.native_vlan_present"), Some(&1));
    assert!(!result.values().any(|&value| value == 42));
    assert!(llc(&[SNAP, &[32, 0, 1], data]).is_empty());
}

#[test]
fn tags_and_labels_omit_ids() {
    let result = ethernet(
        0x88a8,
        &[
            0xb0, 42, 0x81, 0, 0x20, 43, 0x88, 0x47, 0, 2, 0xaa, 64, 0, 2, 0xb1, 32,
        ],
    );
    assert_eq!(result.get("vlan.outer.pcp"), Some(&5));
    assert_eq!(result.get("vlan.outer.dei"), Some(&1));
    assert_eq!(result.get("vlan.inner.pcp"), Some(&1));
    assert_eq!(result.get("mpls.stack_depth"), Some(&2));
    assert_eq!(result.get("mpls.top_ttl"), Some(&64));
    assert!(!result.values().any(|&value| matches!(value, 42 | 43)));
    assert!(ethernet(0x8848, &[0, 2, 0xaa, 64, 0, 2]).is_empty());
}

#[test]
fn dtp_and_pagp_require_whole_tlvs() {
    let dtp = &[32, 4, 1, 0, 2, 0, 5, 3][..];
    assert_eq!(llc(&[SNAP, dtp]).get("dtp.tlv_count"), Some(&1));
    assert!(llc(&[SNAP, dtp, &[0, 1, 0, 3]]).is_empty());
    let pagp = &[1, 4, 1, 7][..];
    assert_eq!(
        llc(&[SNAP, pagp, &[0; 42], &[0, 1, 0, 1, 0, 5, 65]]).get("pagp.flags"),
        Some(&7)
    );
    assert!(llc(&[SNAP, pagp, &[0; 42], &[0, 1]]).is_empty());
}

#[test]
fn vtp_bounds_domain_and_records() {
    let subset = &[32, 3, 2, 2, 1, 3][..];
    assert_eq!(
        llc(&[SNAP, subset, &[0; 36], &[12], &[0; 11]]).get("vtp.record_count"),
        Some(&1)
    );
    assert!(llc(&[SNAP, subset, &[0; 36], &[12], &[0; 10]]).is_empty());
    assert!(llc(&[SNAP, &[32, 3, 1, 3, 0, 33], &[0; 34]]).is_empty());
}

#[test]
fn lacp_requires_terminator() {
    let data = [
        &[1, 1, 1, 20][..],
        &[0; 14],
        &[63, 0, 0, 0, 2, 20],
        &[0; 14],
        &[7, 0, 0, 0, 3, 16],
        &[0; 14],
    ]
    .concat();
    assert!(ethernet(0x8809, &data).is_empty());
    let result = ethernet(0x8809, &[data.as_slice(), &[0, 0]].concat());
    assert_eq!(result.get("lacp.actor_state"), Some(&63));
    assert_eq!(result.get("lacp.partner_state"), Some(&7));
}

#[test]
fn isl_bounds_inner_frame() {
    let header = &[
        1, 0, 12, 0, 0, 3, 2, 0, 0, 0, 0, 1, 0, 76, 170, 170, 3, 0, 0, 12, 0, 85, 0, 0, 0, 0,
    ][..];
    assert_eq!(
        fields(LinkType::Ethernet, &[header, &[0; 64]].concat()).get("isl.inner_length"),
        Some(&64)
    );
    assert!(fields(LinkType::Ethernet, &[header, &[0; 63]].concat()).is_empty());
}

#[test]
fn cooked_mpls_stops_at_stack_budget() {
    let sll = &[&[0; 14][..], &[0x88, 0x48]].concat();
    let bottom = &[0, 0, 1, 8][..];
    let valid = &[sll.as_slice(), &[0; 124], bottom, &[0; 8]].concat();
    assert_eq!(
        fields(LinkType::LinuxSll, valid).get("mpls.stack_depth"),
        Some(&32)
    );
    assert!(
        fields(
            LinkType::LinuxSll,
            &[sll.as_slice(), &[0; 128], bottom].concat()
        )
        .is_empty()
    );
    assert!(fields(LinkType::Ieee80211, valid).is_empty());
}

#[test]
fn vtp_summary_and_request_omit_domain() {
    let summary = llc(&[
        SNAP,
        &[32, 3, 1, 1, 2, 4],
        &[65; 32],
        &[1, 2, 3, 4],
        &[79; 32],
    ]);
    assert_eq!(
        summary,
        Fields::from([
            ("vtp.version", 1),
            ("vtp.code", 1),
            ("vtp.followers", 2),
            ("vtp.revision", 0x0102_0304)
        ])
    );
    let request = llc(&[SNAP, &[32, 3, 2, 3, 0, 4], &[65; 34]]);
    assert_eq!(request, Fields::from([("vtp.version", 2), ("vtp.code", 3)]));
}

#[test]
fn tagged_invalid_body_preserves_only_tag() {
    let result = ethernet(0x8100, &[0x10, 42, 0x88, 0x09, 1, 1, 1, 20]);
    assert_eq!(
        result,
        Fields::from([
            ("vlan.outer.tpid", 0x8100),
            ("vlan.depth", 1),
            ("vlan.priority_count", 0),
            ("vlan.outer.priority_tagged", 0),
            ("vlan.outer.pcp", 0),
            ("vlan.outer.dei", 1)
        ])
    );
}

#[test]
fn invalid_snap_and_tree_headers_are_ignored() {
    assert!(llc(&[&[170, 170, 3, 0, 0, 1, 32, 4, 1, 0, 2, 0, 5, 3]]).is_empty());
    assert!(llc(&[SNAP, &[1, 11, 0, 0, 2, 2], &[0; 32], &[0, 0, 0, 2, 1]]).is_empty());
    assert!(
        llc(&[
            &[0x42, 0x42, 3, 0, 0, 3, 2],
            &[0; 31],
            &[1, 0, 64],
            &[0; 64]
        ])
        .is_empty()
    );
}

#[test]
fn full_tag_stack_and_bottom_label() {
    let result = ethernet(
        0x88a8,
        &[
            0x10, 0, 0x81, 0, 0x40, 1, 0x81, 0, 0x70, 0, 0x81, 0, 0, 4, 0x88, 0x47, 0, 0, 0, 7, 0,
            0, 6, 3, 0, 0, 11, 8, 0, 0, 1, 1,
        ],
    );
    for (name, value) in [
        ("vlan.depth", 4),
        ("vlan.priority_count", 2),
        ("vlan.outer.priority_tagged", 1),
        ("vlan.second.pcp", 2),
        ("vlan.third.dei", 1),
        ("vlan.inner.priority_tagged", 0),
        ("mpls.top_bos", 0),
        ("mpls.bottom_ttl", 8),
        ("mpls.bottom_tc", 5),
        ("mpls.min_ttl", 3),
    ] {
        assert_eq!(result.get(name), Some(&value), "{name}");
    }
}

#[test]
fn lacp_flags_are_independent() {
    for (bit, flag) in [
        "active",
        "short_timeout",
        "aggregation",
        "synchronization",
        "collecting",
        "distributing",
        "defaulted",
        "expired",
    ]
    .into_iter()
    .enumerate()
    {
        let state = 1_u8 << bit;
        let body = [
            &[1, 1, 1, 20][..],
            &[0; 14],
            &[state, 0, 0, 0, 2, 20],
            &[0; 14],
            &[!state, 0, 0, 0, 3, 16, 1, 2],
            &[0; 14],
        ]
        .concat();
        let result = ethernet(0x8809, &body);
        assert_eq!(result.get(format!("lacp.actor_{flag}").as_str()), Some(&1));
        assert_eq!(
            result.get(format!("lacp.partner_{flag}").as_str()),
            Some(&0)
        );
        assert_eq!(result.get("lacp.collector_max_delay_us"), Some(&2580));
    }
}
