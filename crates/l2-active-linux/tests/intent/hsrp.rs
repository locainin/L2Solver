use super::{Intent, IntentKind, test_fixture};
use l2_active::{Limits, first_hop::hsrp::HsrpActiveProbe};
use l2_onpath::MacAddress;
use std::{net::Ipv4Addr, time::Duration};

fn interface() -> Result<crate::InterfaceInfo, Box<dyn std::error::Error>> {
    test_fixture::ipv4(0x1001)
}

#[test]
fn hsrp_intent_retains_only_typed_claim_fields() -> Result<(), Box<dyn std::error::Error>> {
    let probe = HsrpActiveProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(192, 0, 2, 1),
        7,
        *b"cisco\0\0\0",
        Limits::new(Duration::from_secs(2), 10, 4096)?,
    )?;
    let intent = Intent::hsrp_active_probe(&probe)?;
    assert_eq!(intent.tag(), 22);
    assert_eq!(intent.frame(), probe.frame());
    for (attempt, frame) in probe.frames().iter().enumerate() {
        assert_eq!(
            intent.expected_frame(u8::try_from(attempt)?),
            Some(frame.as_slice())
        );
    }
    assert_eq!(intent.expected_frame(3), None);
    assert_eq!(intent.max_sends(), 3);
    assert_eq!(intent.minimum_send_interval(), Duration::from_millis(100));
    let IntentKind::HsrpActiveProbe {
        source,
        virtual_ip,
        group,
        ..
    } = intent.kind()
    else {
        return Err("expected HSRP active probe intent".into());
    };
    assert_eq!(*source, Ipv4Addr::new(192, 0, 2, 10));
    assert_eq!(*virtual_ip, Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(*group, 7);
    intent.validate(&interface()?)?;
    Ok(())
}
