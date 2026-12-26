use std::{error::Error, sync::atomic::AtomicBool};

use l2_active::{
    ReceiveEvent,
    switching::vtp::{
        VTP_ADD_SENDS, VTP_DATABASE_SENDS, VTP_DELETE_SENDS, VtpAddVlanProbe,
        VtpAddVlanTransactionProbe, VtpDeleteMode, VtpDeleteVlanProbe, VtpEthernetVlan,
        VtpEvidence, VtpMessageKind, VtpObservation,
    },
};

use super::super::fixture;
use super::helpers::{
    UPDATER, assert_database_frames, assert_delete_variants_and_rejections, decode_frames, limits,
    mac, vlan_ids,
};
use crate::support;

#[test]
fn add_vlan_probe_encoding_sends_and_validation() -> Result<(), Box<dyn Error>> {
    let lim = limits()?;
    let probe = VtpAddVlanProbe::new(mac(1)?, b"LAB", 0x0102_0305, 37, b"REDTEAM", lim)?;
    assert_eq!(
        (
            probe.domain(),
            probe.revision(),
            probe.vlan_id(),
            probe.vlan_name(),
            VTP_ADD_SENDS
        ),
        (&b"LAB"[..], 0x0102_0305, 37, &b"REDTEAM"[..], 3)
    );

    let decoded = decode_frames(&[probe.frame()], probe.limits())?;
    let Some(VtpEvidence::Message(message)) =
        decoded.observations().first().map(VtpObservation::evidence)
    else {
        return Err("encoded subset did not decode".into());
    };
    assert_eq!(message.domain(), b"LAB");
    let VtpMessageKind::Subset {
        revision,
        sequence,
        vlans,
    } = message.kind()
    else {
        return Err("expected subset message".into());
    };
    assert_eq!((*revision, *sequence), (0x0102_0305, 1));
    let vlan = vlans.first().ok_or("missing VLAN record")?;
    assert_eq!(
        (
            vlan.id(),
            vlan.status(),
            vlan.vlan_type(),
            vlan.mtu(),
            vlan.said(),
            vlan.name()
        ),
        (37, 0, 1, 1500, 100_037, &b"REDTEAM"[..])
    );

    let mut link = support::Link::new(
        vec![fixture::event(fixture::SUMMARY)?, ReceiveEvent::TimedOut],
        Some(0),
    )?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(link.sent.len(), usize::from(VTP_ADD_SENDS));
    assert!(link.sent.iter().all(|frame| frame == probe.frame()));
    assert_eq!(report.observations().len(), 1);

    for (domain, rev, vlan_id, name) in [
        (&b""[..], 1, 37, &b"REDTEAM"[..]),
        (&b"LAB"[..], 1, 0, &b"REDTEAM"[..]),
        (&b"LAB"[..], 1, 4095, &b"REDTEAM"[..]),
        (&b"LAB"[..], 1, 37, &b""[..]),
        (&b"LAB"[..], 1, 37, &[0xff][..]),
        (&b"LAB"[..], 0, 37, &b"REDTEAM"[..]),
    ] {
        assert!(VtpAddVlanProbe::new(mac(1)?, domain, rev, vlan_id, name, lim).is_err());
    }
    Ok(())
}

#[test]
fn add_transaction_database_encoding_run_and_validation() -> Result<(), Box<dyn Error>> {
    let lim = limits()?;
    let current = [
        VtpEthernetVlan::new(1, b"default")?,
        VtpEthernetVlan::new(38, b"RETAIN")?,
        VtpEthernetVlan::new(1002, b"fddi-default")?,
    ];
    let added = VtpEthernetVlan::new(37, b"AUDIT")?;
    let probe = VtpAddVlanTransactionProbe::from_learned_database(
        mac(1)?,
        b"LAB",
        8,
        UPDATER,
        &current,
        added.clone(),
        lim,
    )?;
    assert_eq!(
        (
            probe.learned_revision(),
            probe.revision(),
            probe.added_vlan().id()
        ),
        (8, 9, 37)
    );
    assert_eq!(vlan_ids(probe.advertised_vlans()), [1, 37, 38, 1002]);
    assert_database_frames(probe.frames(), probe.limits(), 9, &[1, 37, 38, 1002])?;

    let mut link = support::Link::new(vec![ReceiveEvent::TimedOut], Some(0))?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(link.sent, probe.frames());
    assert_eq!(
        report.summary().sent_packets(),
        u32::from(VTP_DATABASE_SENDS)
    );

    assert!(
        VtpAddVlanTransactionProbe::from_learned_database(
            mac(1)?,
            b"LAB",
            8,
            UPDATER,
            &[VtpEthernetVlan::new(37, b"EXISTING")?],
            added.clone(),
            lim,
        )
        .is_err()
    );
    assert!(
        VtpAddVlanTransactionProbe::from_learned_database(
            mac(1)?,
            b"LAB",
            u32::MAX,
            UPDATER,
            &[VtpEthernetVlan::new(1, b"default")?],
            added,
            lim,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn delete_probes_encode_digest_run_and_validate() -> Result<(), Box<dyn Error>> {
    let lim = limits()?;
    let current = [
        VtpEthernetVlan::new(1, b"default")?,
        VtpEthernetVlan::new(37, b"AUDIT")?,
        VtpEthernetVlan::new(38, b"RETAIN")?,
        VtpEthernetVlan::new(1002, b"fddi-default")?,
    ];
    let probe = VtpDeleteVlanProbe::new(
        mac(1)?,
        b"LAB",
        9,
        UPDATER,
        &current,
        VtpDeleteMode::One(37),
        lim,
    )?;
    assert_eq!(
        (
            probe.domain(),
            probe.revision(),
            probe.updater(),
            probe.mode(),
            probe.frames().len()
        ),
        (
            &b"LAB"[..],
            9,
            UPDATER,
            VtpDeleteMode::One(37),
            usize::from(VTP_DELETE_SENDS)
        )
    );
    assert_eq!(vlan_ids(probe.retained_vlans()), [1, 38, 1002]);
    let [summary_wire, subset_wire] = probe.frames();
    // IEEE 802.3 frames >= 60 bytes must not carry extra trailing padding beyond their declared length
    assert_eq!(summary_wire.len(), 94);
    assert!(subset_wire.len() > summary_wire.len());
    assert_eq!(
        assert_database_frames(probe.frames(), probe.limits(), 9, &[1, 38, 1002])?,
        1
    );

    let mut link = support::Link::new(vec![ReceiveEvent::TimedOut], Some(0))?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(link.sent, probe.frames());
    assert_eq!(report.summary().sent_packets(), u32::from(VTP_DELETE_SENDS));

    assert_delete_variants_and_rejections(&current, lim)
}
