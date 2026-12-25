use super::test_source;
use l2_capture::LinkType;
use l2_live::capture_with_link_type;

#[test]
fn preserves_live_link_type() -> Result<(), Box<dyn std::error::Error>> {
    for layout in [
        LinkType::Ieee80211,
        LinkType::Ieee80211Radiotap,
        LinkType::Ethernet,
    ] {
        let frame = capture_with_link_type(test_source()?, layout, &[1, 2, 3], 3, 3, 0, 0)?;
        assert_eq!(frame.metadata().link_type(), layout);
    }
    Ok(())
}
