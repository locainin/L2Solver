//! Non-identifying projections from synthetic saved frames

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

fn ip(protocol: u8, body: &[u8], v6: bool) -> Fields {
    let len = u16::try_from(body.len()).unwrap_or_default();
    if v6 {
        ethernet(
            0x86dd,
            &[
                &[0x60, 0, 0, 0][..],
                &len.to_be_bytes(),
                &[protocol, 255],
                &[0; 32],
                body,
            ]
            .concat(),
        )
    } else {
        ethernet(
            0x0800,
            &[
                &[0x45, 0][..],
                &(len + 20).to_be_bytes(),
                &[0, 0, 0, 0, 1, protocol],
                &[0; 10],
                body,
            ]
            .concat(),
        )
    }
}

#[test]
fn router_options_hide_names_and_addresses() {
    for private in [65, 90] {
        let mut ra = vec![134, 0, 0, 0, 64, 0, 0, 90, 0, 0, 0, 30, 0, 0, 0, 10];
        ra.extend([5, 1, 0, 0, 0, 0, 5, 220]);
        ra.extend([25, 3, 0, 0, 0, 0, 1, 0]);
        ra.extend([private; 16]);
        ra.extend([31, 2, 0, 0, 0, 0, 1, 0, 1, private, 0, 0, 0, 0, 0, 0]);
        ra.extend([3, 4, 64, 0, 0, 0, 0, 60, 0, 0, 0, 40, 0, 0, 0, 0]);
        ra.extend([private; 16]);
        assert_eq!(
            ip(58, &ra, true),
            Fields::from([
                ("nd.type", 134),
                ("nd.option_count", 4),
                ("ra.router_lifetime_seconds", 90),
                ("ra.reachable_time_ms", 30),
                ("ra.retrans_timer_ms", 10),
                ("ra.mtu", 1500),
                ("ra.rdnss_present", 1),
                ("ra.dnssl_present", 1),
                ("ra.prefix_count", 1),
                ("ra.min_valid_lifetime_seconds", 60),
                ("ra.min_preferred_lifetime_seconds", 40)
            ])
        );
        ra.extend([1, 0, 0, 0, 0, 0, 0, 0]);
        assert!(ip(58, &ra, true).is_empty());
    }
}

#[test]
fn neighbor_options_require_complete_units() {
    let mut ns = vec![135, 0];
    ns.resize(24, 0);
    ns.extend([1, 1, 1, 2, 3, 4, 5, 6]);
    assert_eq!(
        ip(58, &ns, true),
        Fields::from([("nd.type", 135), ("nd.option_count", 1)])
    );
    ns.pop();
    assert!(ip(58, &ns, true).is_empty());
    let mut ra = vec![134];
    ra.resize(16, 0);
    for option in [
        &[31, 2, 0, 0, 0, 0, 0, 1, 192, 0, 0, 0, 0, 0, 0, 0][..],
        &[25, 1, 0, 0, 0, 0, 0, 1],
        &[5, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ] {
        assert!(ip(58, &[ra.as_slice(), option].concat(), true).is_empty());
    }
}

#[test]
fn reports_bound_sources_and_auxiliary_words() {
    for (kind, width, protocol, key, records, sources) in [
        (
            34,
            4,
            2,
            "igmp.type",
            "igmp.record_count",
            "igmp.source_count",
        ),
        (
            143,
            16,
            58,
            "mld.type",
            "mld.record_count",
            "mld.source_count",
        ),
    ] {
        let mut report = vec![kind, 0, 0, 0, 0, 0, 0, 2, 1, 1, 0, 1];
        report.resize(12 + 2 * width + 4, 91);
        report.extend([6, 0, 0, 0]);
        report.resize(report.len() + width, 92);
        assert_eq!(
            ip(protocol, &report, width == 16),
            Fields::from([(key, kind.into()), (records, 2), (sources, 1)])
        );
        report.pop();
        assert!(ip(protocol, &report, width == 16).is_empty());
    }
    assert_eq!(
        ip(2, &[17, 0, 0, 0, 0, 0, 0, 0], false),
        Fields::from([("igmp.type", 17)])
    );
    let mut query = vec![130];
    query.resize(27, 0);
    query.push(1);
    assert!(ip(58, &query, true).is_empty());
    query.extend([12; 16]);
    assert_eq!(
        ip(58, &query, true),
        Fields::from([("mld.type", 130), ("mld.source_count", 1)])
    );
}

#[test]
fn eap_classifies_only_the_method() {
    for id in [9, 99] {
        assert_eq!(
            ethernet(0x888e, &[2, 0, 0, 6, 2, id, 0, 6, 1, id, 10]),
            Fields::from([("eap.code", 2), ("eap.method", 1)])
        );
    }
    assert!(ethernet(0x888e, &[2, 0, 0, 5, 1, 0, 0, 6, 13, 0]).is_empty());
    assert_eq!(
        ethernet(0x888e, &[2, 0, 0, 4, 3, 0, 0, 4]),
        Fields::from([("eap.code", 3)])
    );
}

#[test]
fn key_metadata_omits_counters_and_material() {
    for private in [43, 88] {
        let mut tag = vec![0x2c, 0];
        tag.resize(14, private);
        assert_eq!(
            ethernet(0x88e5, &tag),
            Fields::from([
                ("macsec.sci_present", 1),
                ("macsec.encrypted", 1),
                ("macsec.sectag_bytes", 14)
            ])
        );
        tag.pop();
        assert!(ethernet(0x88e5, &tag).is_empty());
        let mut mka = vec![3, 5, 0, 56, 3, private, 0, 29];
        mka.resize(40, private);
        mka.extend([255, 0, 0, 16]);
        mka.extend([private; 16]);
        assert_eq!(
            ethernet(0x888e, &mka),
            Fields::from([
                ("mka.version", 3),
                ("mka.parameter_count", 2),
                ("mka.icv_indicator_present", 1)
            ])
        );
        mka.pop();
        assert!(ethernet(0x888e, &mka).is_empty());
    }
}

fn dhcp(body: &[u8], v6: bool) -> Fields {
    let ports = if v6 { [2, 35, 2, 34] } else { [0, 67, 0, 68] };
    let length = u16::try_from(body.len() + 8).unwrap_or_default();
    ip(
        17,
        &[&ports[..], &length.to_be_bytes(), &[0, 0], body].concat(),
        v6,
    )
}

#[test]
fn lease_options_reject_duplicate_timers() {
    let mut msg = vec![2, 1, 6];
    msg.resize(236, 0);
    msg.extend([
        99, 130, 83, 99, 53, 1, 5, 0, 51, 4, 0, 0, 0, 90, 58, 4, 0, 0, 0, 45, 59, 4, 0, 0, 0, 70,
        255,
    ]);
    assert_eq!(
        dhcp(&msg, false),
        Fields::from([
            ("dhcp.message_type", 5),
            ("dhcp.option_count", 4),
            ("dhcp.lease_seconds", 90),
            ("dhcp.renewal_seconds", 45),
            ("dhcp.rebinding_seconds", 70)
        ])
    );
    msg.pop();
    assert!(dhcp(&msg, false).is_empty());
    msg.extend([58, 4, 0, 0, 0, 60, 255]);
    assert!(dhcp(&msg, false).is_empty());
}

#[test]
fn nested_associations_respect_parent_length() {
    let mut msg = vec![
        7, 11, 12, 13, 0, 3, 0, 40, 0, 0, 0, 42, 0, 0, 0, 10, 0, 0, 0, 20, 0, 5, 0, 24,
    ];
    msg.extend([76; 16]);
    msg.extend([0, 0, 0, 30, 0, 0, 0, 40]);
    assert_eq!(
        dhcp(&msg, true),
        Fields::from([
            ("dhcpv6.message_type", 7),
            ("dhcpv6.option_count", 1),
            ("dhcpv6.nested_option_count", 1),
            ("dhcpv6.min_t1_seconds", 10),
            ("dhcpv6.min_t2_seconds", 20),
            ("dhcpv6.min_preferred_lifetime_seconds", 30),
            ("dhcpv6.min_valid_lifetime_seconds", 40)
        ])
    );
    msg.extend([0, 1, 0, 12, 0, 0]);
    assert!(dhcp(&msg, true).is_empty());
    // Shorten the association while leaving the complete address in the datagram
    msg.truncate(48);
    if let Some(length) = msg.get_mut(7) {
        *length = 39;
    }
    assert!(dhcp(&msg, true).is_empty());
}

#[test]
fn relay_suboptions_count_without_identifiers() {
    let mut msg = vec![1, 1, 6];
    msg.resize(236, 0);
    msg.extend([
        99, 130, 83, 99, 53, 1, 1, 82, 7, 1, 2, 77, 78, 2, 1, 79, 255,
    ]);
    assert_eq!(
        dhcp(&msg, false),
        Fields::from([
            ("dhcp.message_type", 1),
            ("dhcp.option_count", 2),
            ("dhcp.relay_suboption_count", 2)
        ])
    );
    msg.truncate(249);
    msg.extend([2, 2, 79, 255]);
    assert!(dhcp(&msg, false).is_empty());
}

#[test]
fn prefix_association_counts_lease_children() {
    let mut msg = vec![
        7, 0, 0, 0, 0, 25, 0, 47, 0, 0, 0, 9, 0, 0, 0, 5, 0, 0, 0, 10, 0, 26, 0, 31, 0, 0, 0, 20,
        0, 0, 0, 30, 64,
    ];
    msg.extend([11; 16]);
    msg.extend([0, 13, 0, 2, 0, 0, 0, 32, 0, 4, 0, 0, 14, 16]);
    assert_eq!(
        dhcp(&msg, true),
        Fields::from([
            ("dhcpv6.message_type", 7),
            ("dhcpv6.option_count", 2),
            ("dhcpv6.nested_option_count", 2),
            ("dhcpv6.min_t1_seconds", 5),
            ("dhcpv6.min_t2_seconds", 10),
            ("dhcpv6.min_preferred_lifetime_seconds", 20),
            ("dhcpv6.min_valid_lifetime_seconds", 30),
            ("dhcpv6.information_refresh_seconds", 3600)
        ])
    );
    if let Some(length) = msg.get_mut(7) {
        *length = 46;
    }
    assert!(dhcp(&msg, true).is_empty());
}

#[test]
fn malformed_tagged_query_keeps_only_tags() {
    let mut frame = vec![0; 12];
    frame.extend([
        0x88, 0xa8, 0, 1, 0x81, 0, 0, 2, 8, 0, 0x45, 0, 0, 32, 0, 0, 0, 0, 1, 2,
    ]);
    frame.extend([0; 10]);
    frame.extend([17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 11, 12, 13, 14]);
    let result = fields(LinkType::Ethernet, &frame);
    assert_eq!(result.len(), 10);
    assert_eq!(result.get("vlan.depth"), Some(&2));
    assert_eq!(result.get("vlan.priority_count"), Some(&0));
    assert!(result.keys().all(|key| key.starts_with("vlan.")));
}

#[test]
fn association_minima_and_budget_span_siblings() {
    let mut msg = vec![7, 0, 0, 0];
    for (id, t1, t2) in [(77, 30, 40), (88, 10, 50)] {
        msg.extend([0, 3, 0, 12, 0, 0, 0, id, 0, 0, 0, t1, 0, 0, 0, t2]);
    }
    msg.extend([0, 4, 0, 8, 0, 0, 0, 9, 0, 13, 0, 0]);
    msg.extend([0, 14, 0, 0].repeat(124));
    let summary = dhcp(&msg, true);
    assert_eq!(summary.get("dhcpv6.min_t1_seconds"), Some(&10));
    assert_eq!(summary.get("dhcpv6.min_t2_seconds"), Some(&40));
    assert_eq!(summary.get("dhcpv6.nested_option_count"), Some(&1));
    msg.extend([0, 14, 0, 0]);
    assert!(dhcp(&msg, true).is_empty());
}

#[test]
fn eap_rejects_unknown_methods_and_request_nak() {
    for method in [0, 3, 255] {
        assert!(ethernet(0x888e, &[2, 0, 0, 6, 1, 88, 0, 6, method, 13]).is_empty());
    }
    assert_eq!(
        ethernet(0x888e, &[2, 0, 0, 6, 2, 88, 0, 6, 3, 13]),
        Fields::from([("eap.code", 2), ("eap.method", 3)])
    );
}

#[test]
fn mka_bounds_optional_sets_before_integrity_value() {
    let mut body = vec![3, 0, 0, 28];
    body.resize(32, 55);
    body.extend([1, 0, 0, 16]);
    body.extend([75; 16]);
    body.extend([85; 16]);
    let frame = [&[3, 5, 0, 68][..], &body].concat();
    assert_eq!(
        ethernet(0x888e, &frame),
        Fields::from([
            ("mka.version", 3),
            ("mka.parameter_count", 2),
            ("mka.icv_indicator_present", 0)
        ])
    );
    if let Some(length) = body.get_mut(35) {
        *length = 17;
    }
    assert!(ethernet(0x888e, &[&[3, 5, 0, 68][..], &body].concat()).is_empty());
}

#[test]
fn dhcp_option_budget_includes_padding_and_end() {
    use l2_codecs::passive::dhcp_message_type;
    let mut msg = vec![0; 236];
    msg.extend([99, 130, 83, 99, 53, 1, 18]);
    msg.extend([0; 126]);
    msg.push(255);
    assert_eq!(dhcp_message_type(&msg), Some(18));
    assert_eq!(dhcp(&msg, false).get("dhcp.option_count"), Some(&1));
    msg.pop();
    msg.extend([0, 255]);
    assert_eq!(dhcp_message_type(&msg), None);
    assert!(dhcp(&msg, false).is_empty());
    msg.truncate(240);
    msg.extend([53, 1, 0, 255]);
    assert_eq!(dhcp_message_type(&msg), None);
}
