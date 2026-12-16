use super::{Intent, IntentKind, test_fixture};
use l2_active::{
    Limits,
    switching::vtp::{
        VtpAddVlanProbe, VtpAddVlanTransactionProbe, VtpDatabaseSnapshot, VtpDeleteMode,
        VtpDeleteVlanProbe, VtpEthernetVlan, VtpVersion,
    },
};
use l2_onpath::MacAddress;
use std::{net::Ipv4Addr, time::Duration};

fn interface() -> Result<crate::InterfaceInfo, Box<dyn std::error::Error>> {
    test_fixture::ethernet(0x1041)
}

fn transaction_fixture()
-> Result<(MacAddress, Limits, VtpDatabaseSnapshot, VtpEthernetVlan), Box<dyn std::error::Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let limits = Limits::new(Duration::from_secs(2), 10, 8192)?;
    let snapshot = VtpDatabaseSnapshot::from_fields(
        source,
        VtpVersion::Two,
        b"LAB",
        7,
        &[VtpEthernetVlan::new(1, b"default")?],
    )?;
    Ok((
        source,
        limits,
        snapshot,
        VtpEthernetVlan::new(37, b"AUDIT")?,
    ))
}

#[test]
fn vtp_intent_retains_only_the_typed_vlan_record() -> Result<(), Box<dyn std::error::Error>> {
    let probe = VtpAddVlanProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        b"LAB",
        7,
        37,
        b"AUDIT",
        Limits::new(Duration::from_secs(2), 10, 4096)?,
    )?;
    let intent = Intent::vtp_add_vlan_probe(&probe)?;
    assert_eq!(intent.tag(), 25);
    assert_eq!(intent.frame(), probe.frame());
    assert_eq!(intent.max_sends(), 3);
    assert_eq!(intent.minimum_send_interval(), Duration::from_millis(100));
    let IntentKind::VtpAddVlanProbe {
        domain,
        revision,
        vlan_id,
        vlan_name,
    } = intent.kind()
    else {
        return Err("expected VTP add-VLAN intent".into());
    };
    assert_eq!(domain, b"LAB");
    assert_eq!(*revision, 7);
    assert_eq!(*vlan_id, 37);
    assert_eq!(vlan_name, b"AUDIT");
    intent.validate(&interface()?)?;
    Ok(())
}

#[test]
fn add_transaction_authorizes_exact_summary_then_subset() -> Result<(), Box<dyn std::error::Error>>
{
    let (source, limits, snapshot, added) = transaction_fixture()?;
    let probe = VtpAddVlanTransactionProbe::from_snapshot(
        source,
        Ipv4Addr::new(192, 0, 2, 10),
        &snapshot,
        added,
        limits,
    )?;
    let intent = Intent::vtp_add_vlan_transaction(&probe)?;
    assert_eq!(intent.tag(), 34);
    assert_eq!(intent.max_sends(), 2);
    assert_eq!(intent.expected_frame(0), Some(probe.frames()[0].as_slice()));
    assert_eq!(intent.expected_frame(1), Some(probe.frames()[1].as_slice()));
    assert_eq!(intent.expected_frame(2), None);
    intent.validate(&interface()?)?;
    Ok(())
}

#[test]
fn delete_transaction_retains_complete_snapshot() -> Result<(), Box<dyn std::error::Error>> {
    let (source, limits, snapshot, added) = transaction_fixture()?;
    let first = snapshot
        .vlans()
        .first()
        .ok_or("missing fixture VLAN")?
        .clone();
    let expanded = VtpDatabaseSnapshot::from_fields(
        source,
        VtpVersion::Two,
        snapshot.domain(),
        snapshot.revision(),
        &[first, added],
    )?;
    let probe = VtpDeleteVlanProbe::from_snapshot(
        source,
        Ipv4Addr::new(192, 0, 2, 10),
        &expanded,
        VtpDeleteMode::One(37),
        limits,
    )?;
    let intent = Intent::vtp_delete_vlan_transaction_from_snapshot(&probe, &expanded)?;
    assert_eq!(intent.tag(), 35);
    assert_eq!(intent.max_sends(), 2);
    assert_eq!(intent.expected_frame(0), Some(probe.frames()[0].as_slice()));
    assert_eq!(intent.expected_frame(1), Some(probe.frames()[1].as_slice()));
    intent.validate(&interface()?)?;
    Ok(())
}
