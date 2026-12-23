use l2_capture::{CaptureMetadata, InterfaceId, LinkType};

#[test]
fn maps_datalinks_and_bounds_unknown() {
    for (raw, kind, label) in [
        (1, LinkType::Ethernet, "Ethernet"),
        (105, LinkType::Ieee80211, "IEEE 802.11"),
        (113, LinkType::LinuxSll, "Linux cooked SLL"),
        (127, LinkType::Ieee80211Radiotap, "IEEE 802.11 Radiotap"),
        (276, LinkType::LinuxSll2, "Linux cooked SLL2"),
        (u16::MAX, LinkType::Unknown(u16::MAX), "unknown (65535)"),
    ] {
        assert_eq!(LinkType::from(raw), kind);
        assert_eq!(u16::from(kind), raw);
        assert_eq!(kind.to_string(), label);
    }
}

#[test]
fn unknown_link_type_not_ethernet() {
    assert!(LinkType::Ethernet.is_ethernet());
    assert_eq!(LinkType::Unknown(101).name(), "unknown");
    assert!(LinkType::Ethernet.is_supported());
    assert!(LinkType::Ieee80211.is_supported());
    assert!(LinkType::LinuxSll.is_supported());
    assert!(LinkType::Ieee80211Radiotap.is_supported());
    assert!(LinkType::LinuxSll2.is_supported());
    assert!(!LinkType::LinuxSll.is_ethernet());
    assert!(!LinkType::LinuxSll2.is_wireless());
    assert!(!LinkType::Unknown(101).is_supported());
    assert!(!LinkType::Unknown(101).is_ethernet());
    assert!(!LinkType::Ethernet.is_wireless());
    assert!(LinkType::Ieee80211.is_wireless());
    assert!(LinkType::Ieee80211Radiotap.is_wireless());
    assert!(!LinkType::Unknown(127).is_wireless());
}

#[test]
fn metadata_keeps_checked_link_type() {
    let metadata = CaptureMetadata::new(
        InterfaceId {
            section: 2,
            index: 4,
        },
        12,
        None,
        None,
        l2_capture::Direction::Unknown,
        None,
        l2_capture::FcsStatus::Unknown,
    )
    .with_link_type(LinkType::Ieee80211Radiotap);

    assert_eq!(metadata.link_type(), LinkType::Ieee80211Radiotap);
}
