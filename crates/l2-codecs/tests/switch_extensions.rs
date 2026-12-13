//! Saved, synthetic switch bodies exercise the public scalar projection

mod lldp_fixture;
use l2_capture::LinkType;
use l2_codecs::review::fields;
use lldp_fixture::{CHASSIS, PORT, TTL, lldp};
use std::collections::BTreeMap;

type Fields = BTreeMap<&'static str, u64>;
const LLC: &[u8] = &[66, 66, 3];
const SNAP: &[u8] = &[170, 170, 3, 0, 0, 12];

fn review(parts: &[&[u8]]) -> Fields {
    let body = parts.concat();
    let size = u16::try_from(body.len()).unwrap_or_default();
    let header = &[
        &[0; 12][..],
        &[0x88, 168, 0, 1, 129, 0, 0, 2],
        &size.to_be_bytes(),
    ]
    .concat();
    let mut result = fields(LinkType::Ethernet, &[header.as_slice(), &body].concat());
    assert!(result.len() <= 64 && result.values().all(|&n| u32::try_from(n).is_ok()));
    result.retain(|key, _| !key.starts_with("vlan."));
    result
}

#[test]
fn rapid_timers_preserve_fractional_age() {
    for prefix in [LLC, &[SNAP, &[1, 11]].concat()] {
        let body = [
            &[0, 0, 2, 2, 0x7b][..],
            &[77; 22],
            &[1, 128, 1, 129, 2, 0, 15, 0, 0],
        ]
        .concat();
        let result = review(&[prefix, &body]);
        assert_eq!(result.get("stp.message_age_ticks"), Some(&384));
        assert_eq!(result.get("stp.max_age_ticks"), Some(&385));
        assert_eq!(result.get("stp.hello_time_ticks"), Some(&512));
        assert_eq!(result.get("stp.forward_delay_ticks"), Some(&3840));
        assert_eq!(result.get("stp.age_expired"), Some(&0));
        assert_eq!(result.get("stp.port_role"), Some(&2));
        for key in [
            "stp.learning",
            "stp.forwarding",
            "stp.agreement",
            "stp.proposal",
            "stp.topology_change",
        ] {
            assert_eq!(result.get(key), Some(&1), "{key}");
        }
        assert!(review(&[prefix, body.split_at(35).0]).is_empty());
    }
}

#[test]
fn classic_flags_exclude_rapid_bits() {
    let result = review(&[
        SNAP,
        &[1, 11, 0, 0, 0, 0, 255],
        &[0; 22],
        &[1, 0, 1, 0, 2, 0, 15, 0],
    ]);
    assert_eq!(result.get("stp.age_expired"), Some(&1));
    assert_eq!(result.get("stp.topology_change_ack"), Some(&1));
    assert!(!result.contains_key("stp.port_role"));
    assert!(!result.contains_key("stp.forwarding"));
}

#[test]
fn mst_aggregates_only_declared_instances() {
    for id in [42, 77] {
        let result = review(&[
            LLC,
            &[0, 0, 3, 2, 0],
            &[id; 22],
            &[2, 0, 1, 0, 2, 0, 15, 0, 0, 0, 96, 0],
            &[id; 62],
            &[18, 33],
            &[id; 14],
            &[9, 32],
            &[id; 14],
            &[4],
            &[255; 16],
        ]);
        assert_eq!(result.get("mstp.instance_count"), Some(&2));
        assert_eq!(result.get("mstp.min_remaining_hops"), Some(&4));
        assert_eq!(result.get("mstp.max_remaining_hops"), Some(&9));
        assert_eq!(result.get("mstp.forwarding_count"), Some(&2));
        assert_eq!(result.get("mstp.topology_change_count"), Some(&1));
        assert_eq!(result.get("stp.age_expired"), Some(&1));
        assert!(!result.values().any(|&v| v == u64::from(id)));
    }
}

fn med(items: &[&[u8]]) -> Fields {
    let mut entries = vec![CHASSIS, PORT, TTL];
    entries.extend(items.iter().map(|&value| (127, value)));
    fields(
        LinkType::Ethernet,
        &[&[0; 12][..], &[136, 204], &lldp(&entries)].concat(),
    )
}

#[test]
fn med_hides_inventory_and_location() {
    for id in [42, 77] {
        let result = med(&[
            &[0, 18, 187, 4, 0x53, 0, 125],
            &[0, 18, 187, 5, id],
            &[0, 18, 187, 11, id],
            &[0, 18, 187, 3, 3, id],
            &[0, 18, 187, 99, id],
        ]);
        assert_eq!(
            result,
            Fields::from([
                ("lldp_med.inventory_count", 2),
                ("lldp_med.location_present", 1),
                ("lldp_med.power_mw", 12500),
                ("lldp_med.power_type", 1),
                ("lldp_med.power_source", 1),
                ("lldp_med.power_priority", 3),
                ("lldp_med.unknown_count", 1)
            ])
        );
    }
}

#[test]
fn med_ambiguous_scalars_are_omitted() {
    let result = med(&[
        &[0, 18, 187, 1, 0, 3, 2],
        &[0, 18, 187, 1, 0, 7, 3],
        &[0, 18, 187, 4, 0, 1],
        &[0, 18, 187, 2, 1, 0, 0, 0],
        &[0, 18, 187, 2, 2, 0, 0, 0],
    ]);
    assert_eq!(
        result,
        Fields::from([
            ("lldp_med.duplicate_count", 1),
            ("lldp_med.invalid_count", 1),
            ("lldp_med.max_priority", 0),
            ("lldp_med.max_dscp", 0),
            ("lldp_med.policy_count", 2)
        ])
    );
}

#[test]
fn cdp_omits_conflicts_and_private_values() {
    // Checksums cover both the identities and opaque power request IDs
    for (id, checksum) in [(42, 0x355c_u16), (77, 0xa8ac)] {
        let result = review(&[
            SNAP,
            &[32, 0, 2, 120],
            &checksum.to_be_bytes(),
            &[
                0, 1, 0, 5, id, 0, 3, 0, 5, id, 0, 16, 0, 6, 1, 244, 0, 23, 0, 6, 0, id, 0, 5, 0,
                6, id, id, 0, 11, 0, 5, 1, 0, 11, 0, 5, 0, 255, 255, 0, 4, 0, 25, 0, 12, id, id,
                id, id, 0, 0, 3, 232,
            ],
        ]);
        assert_eq!(
            result,
            Fields::from([
                ("cdp.version", 2),
                ("cdp.hold_seconds", 120),
                ("cdp.tlv_count", 9),
                ("cdp.power_mw", 500),
                ("cdp.power_requested_count", 1),
                ("cdp.location_present", 1),
                ("cdp.inventory_count", 1),
                ("cdp.duplicate_count", 1),
                ("cdp.unknown_count", 1)
            ])
        );
    }
}

#[test]
fn med_invalid_copy_does_not_change_inventory_presence() {
    let empty = &[0, 18, 187, 5][..];
    let valid = &[0, 18, 187, 5, 65][..];
    for copies in [[empty, valid], [valid, empty]] {
        assert_eq!(
            med(&copies),
            Fields::from([
                ("lldp_med.inventory_count", 1),
                ("lldp_med.duplicate_count", 1),
                ("lldp_med.invalid_count", 1)
            ])
        );
    }
}

#[test]
fn empty_mst_has_no_hop_extrema() {
    let result = review(&[LLC, &[0, 0, 3, 2], &[0; 32], &[0, 64], &[0; 64]]);
    assert_eq!(result.get("mstp.instance_count"), Some(&0));
    assert!(!result.contains_key("mstp.min_remaining_hops"));
    assert!(!result.contains_key("mstp.max_remaining_hops"));
}

#[test]
fn unknown_vtp_layout_does_not_reuse_legacy_records() {
    assert!(review(&[SNAP, &[32, 3, 3, 2, 1, 3], &[0; 36], &[12], &[0; 11]]).is_empty());
}

#[test]
fn cdp_rejects_partial_power_levels() {
    let result = review(&[
        SNAP,
        &[32, 0, 2, 120, 0x9f, 0x50],
        &[0, 1, 0, 5, 65, 0, 3, 0, 5, 66],
        &[0, 4, 0, 8, 0, 0, 0, 9, 0, 17, 0, 8, 0, 0, 5, 220],
        &[0, 26, 0, 12, 1, 2, 3, 4, 0, 0, 0, 100],
        &[
            0, 25, 0, 10, 1, 2, 3, 4, 5, 6, 0, 16, 0, 4, 0, 11, 0, 6, 1, 1,
        ],
    ]);
    assert_eq!(
        result,
        Fields::from([
            ("cdp.version", 2),
            ("cdp.hold_seconds", 120),
            ("cdp.tlv_count", 8),
            ("cdp.capabilities", 9),
            ("cdp.mtu", 1500),
            ("cdp.power_available_count", 1),
            ("cdp.invalid_count", 3)
        ])
    );
}

#[test]
fn mst_config_and_master_omit_region_identity() {
    for opaque in [41, 79] {
        let result = review(&[
            LLC,
            &[0, 0, 3, 2],
            &[0; 32],
            &[0, 80, 0],
            &[opaque; 32],
            &[1, 2],
            &[opaque; 16],
            &[0, 0, 1, 3],
            &[opaque; 8],
            &[7, 128],
            &[0; 15],
        ]);
        assert_eq!(result.get("mstp.config_revision"), Some(&258));
        assert_eq!(result.get("mstp.internal_root_cost"), Some(&259));
        assert_eq!(result.get("mstp.master_count"), Some(&1));
        assert!(!result.values().any(|&v| v == u64::from(opaque)));
    }
}

#[test]
fn pvst_origin_checks_reserved_values() {
    for (origin, valid) in [(0_u16, 0), (1, 1), (4094, 1), (4095, 0), (4097, 0)] {
        let result = review(&[
            SNAP,
            &[1, 11],
            &[0; 35],
            &[0, 0, 0, 2],
            &origin.to_be_bytes(),
        ]);
        assert_eq!(result.get("pvst.origin_valid"), Some(&valid));
    }
    assert!(review(&[SNAP, &[1, 11], &[0; 35], &[0, 0, 0, 2, 1]]).is_empty());
}

#[test]
fn ieee_extensions_keep_only_link_properties() {
    for opaque in [41, 79] {
        let result = med(&[
            &[0, 128, 194, 1, 0, opaque],
            &[0, 128, 194, 3, 0, opaque, 1, opaque],
            &[0, 128, 194, 7, 1, 0, 0, 0, opaque],
            &[0, 18, 15, 1, 3, 0, 0, 0, 16],
            &[0, 18, 15, 3, 3, 0, 0, 0, opaque],
            &[0, 18, 15, 4, 5, 220],
        ]);
        assert_eq!(
            result,
            Fields::from([
                ("lldp_8021.pvid_present", 1),
                ("lldp_8021.vlan_name_count", 1),
                ("lldp_8021.aggregation_capable", 1),
                ("lldp_8021.aggregation_enabled", 0),
                ("lldp_8023.autoneg_supported", 1),
                ("lldp_8023.autoneg_enabled", 1),
                ("lldp_8023.mau_type", 16),
                ("lldp_8023.aggregation_capable", 1),
                ("lldp_8023.aggregation_enabled", 1),
                ("lldp_8023.max_frame_size", 1500),
            ])
        );
    }
}

#[test]
fn ieee_diagnostics_are_scoped_by_oui() {
    let result = med(&[
        &[0, 18, 15, 4, 5, 220],
        &[0, 18, 15, 4, 1],
        &[0, 128, 194, 3, 0, 1, 2, 3],
        &[0, 128, 194, 99],
        &[0, 18, 15, 99],
    ]);
    assert_eq!(
        result,
        Fields::from([
            ("lldp_8023.duplicate_count", 1),
            ("lldp_8023.invalid_count", 1),
            ("lldp_8021.invalid_count", 1),
            ("lldp_8021.unknown_count", 1),
            ("lldp_8023.unknown_count", 1)
        ])
    );
}

#[test]
fn med_policy_excludes_unknown_qos() {
    let result = med(&[
        &[0, 18, 187, 2, 1, 0x40, 1, 0x6e],
        &[0, 18, 187, 2, 2, 0x80, 255, 255],
    ]);
    assert_eq!(
        result,
        Fields::from([
            ("lldp_med.policy_count", 2),
            ("lldp_med.tagged_policy_count", 1),
            ("lldp_med.unknown_policy_count", 1),
            ("lldp_med.max_priority", 5),
            ("lldp_med.max_dscp", 46)
        ])
    );
}

#[test]
fn med_policy_requires_whole_known_record_for_qos() {
    let result = med(&[
        &[0, 18, 187, 2, 1, 0, 1],
        &[0, 18, 187, 2, 1, 0xc0, 255, 255],
    ]);
    assert_eq!(
        result,
        Fields::from([
            ("lldp_med.invalid_count", 1),
            ("lldp_med.policy_count", 1),
            ("lldp_med.unknown_policy_count", 1)
        ])
    );
}
