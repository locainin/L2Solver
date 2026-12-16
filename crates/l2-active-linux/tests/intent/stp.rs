use super::{Intent, IntentKind, test_fixture};
use l2_active::{
    Limits,
    stp::{StpGuardProbe, StpTcnProbe},
};
use l2_onpath::MacAddress;
use std::time::Duration;

fn interface() -> Result<crate::InterfaceInfo, Box<dyn std::error::Error>> {
    test_fixture::ethernet(0x1041)
}

#[test]
fn tcn_intent_reconstructs_the_fixed_three_frame_profile() -> Result<(), Box<dyn std::error::Error>>
{
    let probe = StpTcnProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        Limits::new(Duration::from_secs(2), 10, 4096)?,
    )?;
    let intent = Intent::stp_tcn_probe(&probe)?;
    assert_eq!(intent.tag(), 24);
    assert_eq!(intent.frame(), probe.frame());
    assert_eq!(intent.expected_frame(0), Some(probe.frame()));
    assert_eq!(intent.expected_frame(2), Some(probe.frame()));
    assert_eq!(intent.expected_frame(3), None);
    assert_eq!(intent.max_sends(), 3);
    assert_eq!(intent.minimum_send_interval(), Duration::from_millis(100));
    assert!(matches!(intent.kind(), IntentKind::StpTcnProbe));
    intent.validate(&interface()?)?;
    Ok(())
}

#[test]
fn stp_intent_reconstructs_the_fixed_three_frame_profile() -> Result<(), Box<dyn std::error::Error>>
{
    let probe = StpGuardProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        Limits::new(Duration::from_secs(2), 10, 4096)?,
    )?;
    let intent = Intent::stp_guard_probe(&probe)?;
    assert_eq!(intent.tag(), 19);
    assert_eq!(intent.frame(), probe.frame());
    assert_eq!(intent.max_sends(), 3);
    assert_eq!(intent.minimum_send_interval(), Duration::from_millis(100));
    assert!(matches!(intent.kind(), IntentKind::StpGuardProbe));
    intent.validate(&interface()?)?;
    Ok(())
}
