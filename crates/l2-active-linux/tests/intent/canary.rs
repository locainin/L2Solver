use super::{Intent, IntentKind, test_fixture};
use l2_active::{
    Limits,
    canary::{BROADCAST_MAC, CanaryEncapsulation, CanaryTx},
};
use l2_core::MacAddress;
use std::{io, time::Duration};

fn tx() -> Result<CanaryTx, Box<dyn std::error::Error>> {
    Ok(CanaryTx::from_double_tagged_payload(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        BROADCAST_MAC,
        10,
        20,
        [0xab; l2_canary::WIRE_LEN],
        Limits::new(Duration::from_secs(1), 10, 4_096)?,
    )?)
}

fn single_tag_tx() -> Result<CanaryTx, Box<dyn std::error::Error>> {
    Ok(CanaryTx::from_single_tagged_payload(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        BROADCAST_MAC,
        37,
        [0xcd; l2_canary::WIRE_LEN],
        Limits::new(Duration::from_secs(1), 10, 4_096)?,
    )?)
}

#[test]
fn single_tag_intent_retains_only_typed_vlan_and_exact_frame()
-> Result<(), Box<dyn std::error::Error>> {
    let tx = single_tag_tx()?;
    let intent = Intent::canary_tx(&tx)?;
    assert_eq!(intent.tag(), 32);
    assert_eq!(intent.frame(), tx.frame());
    assert!(matches!(
        intent.kind(),
        IntentKind::CanaryTx {
            encapsulation: CanaryEncapsulation::SingleTagged { vlan: 37 },
            ..
        }
    ));
    intent.validate(&test_fixture::with_vlan(None)?)?;
    Ok(())
}

#[test]
fn single_tag_listener_retains_exact_vlan_scope() -> Result<(), Box<dyn std::error::Error>> {
    let intent = Intent::listen(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        Limits::new(Duration::from_secs(1), 10, 4_096)?,
        super::ListenKind::CanarySingleTagged { vlan: 37 },
    );
    assert_eq!(intent.tag(), 33);
    intent.validate(&test_fixture::with_vlan(None)?)?;

    let invalid = Intent::listen(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        Limits::new(Duration::from_secs(1), 10, 4_096)?,
        super::ListenKind::CanarySingleTagged { vlan: 0 },
    );
    assert_eq!(
        invalid
            .validate(&test_fixture::with_vlan(None)?)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    Ok(())
}

#[test]
fn double_tag_intent_retains_only_typed_vlan_fields_and_exact_frame()
-> Result<(), Box<dyn std::error::Error>> {
    let tx = tx()?;
    let intent = Intent::canary_tx(&tx)?;
    assert_eq!(intent.tag(), 17);
    assert_eq!(intent.frame(), tx.frame());
    assert!(matches!(
        intent.kind(),
        IntentKind::CanaryTx {
            encapsulation: CanaryEncapsulation::DoubleTagged {
                outer_vlan: 10,
                inner_vlan: 20,
            },
            ..
        }
    ));
    intent.validate(&test_fixture::with_vlan(None)?)?;
    Ok(())
}

#[test]
fn double_tag_intent_rejects_a_vlan_subinterface() -> Result<(), Box<dyn std::error::Error>> {
    let parent = l2_capture::LinuxInterfaceIdentity::new(1, 2, 3, 6, 7)?;
    let vlan = crate::VlanInfo {
        id: 10,
        protocol: crate::VlanProtocol::Ieee8021Q,
        parent,
        reorders_headers: true,
    };
    assert_eq!(
        Intent::canary_tx(&tx()?)?
            .validate(&test_fixture::with_vlan(Some(vlan))?)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::Unsupported)
    );
    let mac = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let limits = Limits::new(Duration::from_secs(1), 10, 4_096)?;
    for kind in [
        super::ListenKind::CanarySingleTagged { vlan: 37 },
        super::ListenKind::CanaryDoubleTagged {
            outer_vlan: 10,
            inner_vlan: 20,
        },
    ] {
        let listener = Intent::listen(mac, limits, kind);
        assert_eq!(listener.max_sends(), 0);
        assert_eq!(
            listener
                .validate(&test_fixture::with_vlan(Some(vlan))?)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::Unsupported)
        );
    }
    Ok(())
}

#[test]
fn double_tag_listener_retains_exact_vlan_scope() -> Result<(), Box<dyn std::error::Error>> {
    let intent = Intent::listen(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        Limits::new(Duration::from_secs(1), 10, 4_096)?,
        super::ListenKind::CanaryDoubleTagged {
            outer_vlan: 10,
            inner_vlan: 20,
        },
    );
    assert_eq!(intent.tag(), 21);
    intent.validate(&test_fixture::with_vlan(None)?)?;

    let invalid = Intent::listen(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        Limits::new(Duration::from_secs(1), 10, 4_096)?,
        super::ListenKind::CanaryDoubleTagged {
            outer_vlan: 10,
            inner_vlan: 10,
        },
    );
    assert_eq!(
        invalid
            .validate(&test_fixture::with_vlan(None)?)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    Ok(())
}
