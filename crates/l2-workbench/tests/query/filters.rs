use crate::support::TestResult;
use l2_workbench::query::{IpCidr, IpDirection, Selector};

#[test]
fn filter_parser_accepts_explicit_bounded_values_protocols_and_fields() -> TestResult {
    let selector = Selector::parse(&[
        "ip=192.0.2.0/24",
        "ip_direction=destination",
        "protocol=tcp",
        "dport=443",
        "packet=10..20",
        "interface=2:4",
        "vlan=37",
        "kind=packet",
        "status=observed",
    ])?;
    assert_eq!(
        (
            selector.ip_direction,
            selector.destination_port,
            selector.packet_range.map(|r| (r.first, r.last)),
            selector.interface.map(|s| (s.section, s.index)),
            selector.vlan,
        ),
        (
            IpDirection::Destination,
            Some(443),
            Some((10, 20)),
            Some((2, 4)),
            Some(37),
        )
    );

    for protocol in ["arp", "icmp", "icmpv6", "1", "58", "255"] {
        assert_eq!(
            Selector::parse(&[&format!("proto={protocol}")])?
                .protocol
                .as_deref(),
            Some(protocol)
        );
    }

    let fielded = Selector::parse(&["ip=192.0.2.10", "time=12..20", "field.ip.proto=1"])?;
    let exact = "192.0.2.10".parse()?;
    assert!(fielded.ip.is_some_and(|network| network.contains(exact)));
    assert_eq!(
        fielded.time_range.map(|r| (r.first, r.last)),
        Some((12, 20))
    );
    assert_eq!(
        fielded
            .fields
            .first()
            .map(|f| (f.name.as_str(), f.value.as_str())),
        Some(("ip.proto", "1"))
    );
    Ok(())
}

#[test]
fn filter_parser_rejects_invalid_expressions_and_bounds() {
    for filters in [
        vec!["unknown=value"],
        vec!["ip=192.0.2.1/24; true"],
        vec!["protocol=sctp"],
        vec!["protocol=256"],
        vec!["field.ip.src;true=192.0.2.1"],
        vec!["time=20..12"],
        vec!["time=1.5..2"],
        vec!["port=65536"],
        vec!["packet=20..10"],
        vec!["vlan=4095"],
        vec!["kind=packet", "kind=tcp_episode"],
        vec!["src=192.0.2.0/24", "source=192.0.2.0/24"],
    ] {
        assert!(Selector::parse(&filters).is_err(), "accepted {filters:?}");
    }

    let too_many = vec!["kind=packet"; 33];
    let too_long_kind = format!("kind={}", "a".repeat(65));
    assert!(Selector::parse(&too_many).is_err());
    assert!(Selector::parse(&[&too_long_kind]).is_err());
}

#[test]
fn cidr_matching_family_prefix_bounds() -> TestResult {
    let ipv4 = IpCidr::parse("192.0.2.0/24")?;
    let ipv6 = IpCidr::parse("2001:db8::/32")?;
    assert!(ipv4.contains("192.0.2.99".parse()?));
    assert!(!ipv4.contains("192.0.3.1".parse()?));
    assert!(!ipv4.contains("2001:db8::1".parse()?));
    assert!(ipv6.contains("2001:db8::1".parse()?));
    assert!(IpCidr::parse("0.0.0.0/0").is_ok());
    assert!(IpCidr::parse("::/0").is_ok());
    assert!(IpCidr::parse("192.0.2.1/33").is_err());
    assert!(IpCidr::parse("192.0.2.1")?.contains("192.0.2.1".parse()?));
    Ok(())
}
