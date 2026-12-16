use super::{Intent, IntentKind, test_fixture};
use l2_active::{
    Limits,
    discovery::{CdpAdvertiseProbe, CdpLoadProbe},
};
use l2_onpath::MacAddress;
use std::time::Duration;

fn interface() -> Result<crate::InterfaceInfo, Box<dyn std::error::Error>> {
    test_fixture::ethernet(0x1001)
}

#[test]
fn cdp_load_intent_authorizes_only_the_indexed_sequence() -> Result<(), Box<dyn std::error::Error>>
{
    let probe = CdpLoadProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        b"audit-switch",
        b"Test0",
        4,
        Limits::new(Duration::from_secs(2), 10, 4096)?,
    )?;
    let intent = Intent::cdp_load_probe(&probe)?;
    assert_eq!(intent.tag(), 26);
    assert_eq!(
        intent.frame(),
        probe
            .frames()
            .first()
            .ok_or("CDP load probe has no first frame")?
    );
    assert_eq!(intent.max_sends(), 4);
    assert_eq!(intent.minimum_send_interval(), Duration::from_millis(50));
    for (attempt, frame) in probe.frames().iter().enumerate() {
        assert_eq!(
            intent.expected_frame(u8::try_from(attempt)?),
            Some(frame.as_slice())
        );
    }
    assert_eq!(intent.expected_frame(4), None);
    assert!(matches!(intent.kind(), IntentKind::CdpLoadProbe { .. }));
    intent.validate(&interface()?)?;
    Ok(())
}

#[test]
fn cdp_intent_reconstructs_the_fixed_three_frame_profile() -> Result<(), Box<dyn std::error::Error>>
{
    let probe = CdpAdvertiseProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        b"audit-switch",
        b"Test0",
        Limits::new(Duration::from_secs(2), 10, 4096)?,
    )?;
    let intent = Intent::cdp_advertise_probe(&probe)?;
    assert_eq!(intent.tag(), 20);
    assert_eq!(intent.frame(), probe.frame());
    assert_eq!(intent.max_sends(), 3);
    assert_eq!(intent.minimum_send_interval(), Duration::from_millis(100));
    assert!(matches!(
        intent.kind(),
        IntentKind::CdpAdvertiseProbe { .. }
    ));
    intent.validate(&interface()?)?;
    Ok(())
}
