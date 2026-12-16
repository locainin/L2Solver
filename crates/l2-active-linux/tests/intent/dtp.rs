use super::{Intent, IntentKind, test_fixture};
use l2_active::{Limits, switching::dtp::DtpProbe};
use l2_onpath::MacAddress;
use std::time::Duration;

fn interface() -> Result<crate::InterfaceInfo, Box<dyn std::error::Error>> {
    test_fixture::ethernet(0x1001)
}

#[test]
fn dtp_intent_reconstructs_the_fixed_three_frame_profile() -> Result<(), Box<dyn std::error::Error>>
{
    let probe = DtpProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        b"PRIVATE-DOMAIN",
        Duration::from_millis(250),
        Limits::new(Duration::from_secs(2), 10, 4_096)?,
    )?;
    let intent = Intent::dtp_probe(&probe)?;
    assert_eq!(probe.domain(), b"PRIVATE-DOMAIN");
    assert_eq!(intent.tag(), 18);
    assert_eq!(intent.frame(), probe.frame());
    assert_eq!(intent.max_sends(), 3);
    assert_eq!(intent.minimum_send_interval(), Duration::from_millis(250));
    assert!(matches!(intent.kind(), IntentKind::DtpProbe { .. }));
    intent.validate(&interface()?)?;
    Ok(())
}
