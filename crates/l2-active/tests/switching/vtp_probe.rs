use std::{error::Error, net::Ipv4Addr, sync::atomic::AtomicBool, time::Duration};

use l2_active::{
    Limits, ReceiveEvent,
    switching::vtp::{
        VTP_ADD_SENDS, VTP_DATABASE_SENDS, VTP_DELETE_SENDS, VtpAddVlanProbe,
        VtpAddVlanTransactionProbe, VtpDatabaseAcquisitionMonitor, VtpDatabaseAcquisitionPlan,
        VtpDatabaseRequestProbe, VtpDeleteMode, VtpDeleteVlanProbe, VtpEthernetVlan, VtpEvidence,
        VtpMessageKind, VtpMonitor, VtpObservation, VtpProbeError, VtpReport, VtpVersion, VtpVlan,
    },
};
use l2_codecs::switching::{VtpFrame, VtpKind, VtpVlanRecord, VtpVlanTlv};
use l2_core::MacAddress;
use md5::{Digest, Md5};

use super::fixture;
use crate::support;

const UPDATER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);

fn limits() -> Result<Limits, Box<dyn Error>> {
    Ok(Limits::new(Duration::from_secs(1), 32, 65_536)?)
}

fn mac(last: u8) -> Result<MacAddress, Box<dyn Error>> {
    Ok(MacAddress::new([2, 0, 0, 0, 0, last])?)
}

fn decode_frames(frames: &[&[u8]], lim: Limits) -> Result<VtpReport, Box<dyn Error>> {
    let mut events: Vec<ReceiveEvent> = frames
        .iter()
        .map(|frame| fixture::event(frame))
        .collect::<Result<_, _>>()?;
    events.push(ReceiveEvent::TimedOut);
    let mut link = support::Link::new(events, Some(0))?;
    Ok(VtpMonitor::new(lim).run(&mut link, &AtomicBool::new(false))?)
}

fn summary_frame(version: u8, revision: u32, followers: u8) -> VtpFrame {
    VtpFrame {
        version,
        domain: b"LAB".to_vec(),
        kind: VtpKind::Summary {
            revision,
            followers,
            updater: UPDATER,
            timestamp: [0; 12],
            md5_digest: [0; 16],
        },
    }
}

fn subset_frame(version: u8, revision: u32, sequence: u8, vlans: Vec<VtpVlanRecord>) -> VtpFrame {
    VtpFrame {
        version,
        domain: b"LAB".to_vec(),
        kind: VtpKind::Subset {
            revision,
            sequence,
            vlans,
        },
    }
}

fn fddi_record() -> VtpVlanRecord {
    VtpVlanRecord {
        id: 1002,
        status: 1,
        vlan_type: 2,
        mtu: 4352,
        said: 100_010,
        name: b"fddi-default".to_vec(),
        tlvs: vec![VtpVlanTlv {
            tag: 8,
            values: vec![0x1234],
        }],
    }
}

fn default_record() -> VtpVlanRecord {
    VtpVlanRecord {
        id: 1,
        status: 0,
        vlan_type: 1,
        mtu: 1500,
        said: 100_001,
        name: b"default".to_vec(),
        tlvs: Vec::new(),
    }
}

fn assert_summary_digest(frames: &[Vec<u8>; 2]) -> Result<(), Box<dyn Error>> {
    const HEADER: usize = 22;
    let [summary_frame, subset_frame] = frames;
    let mut summary = summary_frame
        .get(HEADER..HEADER + 72)
        .ok_or("short summary")?
        .to_vec();
    let digest: [u8; 16] = summary.get(56..72).ok_or("missing digest")?.try_into()?;
    summary
        .get_mut(56..72)
        .ok_or("missing digest field")?
        .fill(0);
    let subset_payload_len = usize::from(u16::from_be_bytes(
        subset_frame
            .get(12..14)
            .ok_or("missing length")?
            .try_into()?,
    ));
    let records = subset_frame
        .get(HEADER + 40..14 + subset_payload_len)
        .ok_or("short subset")?;
    let mut input = Vec::new();
    input.extend_from_slice(&[0; 16]);
    input.extend_from_slice(&summary);
    input.extend_from_slice(records);
    input.extend_from_slice(&[0; 16]);
    assert_eq!(digest, <[u8; 16]>::from(Md5::digest(input)));
    Ok(())
}

fn vlan_ids(vlans: &[VtpEthernetVlan]) -> Vec<u16> {
    vlans.iter().map(VtpEthernetVlan::id).collect()
}

fn assert_database_frames(
    frames: &[Vec<u8>; 2],
    lim: Limits,
    expected_revision: u32,
    expected_vlans: &[u16],
) -> Result<u8, Box<dyn Error>> {
    let [summary_wire, subset_wire] = frames;
    let decoded = decode_frames(&[summary_wire, subset_wire], lim)?;
    assert!(matches!(
        decoded.observations().first().map(VtpObservation::evidence),
        Some(VtpEvidence::Message(message))
            if matches!(
                message.kind(),
                VtpMessageKind::Summary {
                    revision,
                    followers: 1,
                    updater,
                } if *revision == expected_revision && *updater == UPDATER
            )
    ));
    let Some(VtpEvidence::Message(sub_msg)) =
        decoded.observations().get(1).map(VtpObservation::evidence)
    else {
        return Err("subset did not decode".into());
    };
    let VtpMessageKind::Subset {
        revision,
        sequence,
        vlans,
    } = sub_msg.kind()
    else {
        return Err("expected subset message".into());
    };
    assert_eq!(*revision, expected_revision);
    assert_eq!(
        vlans.iter().map(VtpVlan::id).collect::<Vec<_>>(),
        expected_vlans
    );
    assert_summary_digest(frames)?;
    Ok(*sequence)
}

fn assert_delete_variants_and_rejections(
    current: &[VtpEthernetVlan],
    lim: Limits,
) -> Result<(), Box<dyn Error>> {
    let all = VtpDeleteVlanProbe::new(
        mac(1)?,
        b"LAB",
        9,
        UPDATER,
        current,
        VtpDeleteMode::AllUserVlans,
        lim,
    )?;
    assert_eq!(vlan_ids(all.retained_vlans()), [1, 1002]);
    assert_summary_digest(all.frames())?;

    let two_vlans = current.get(..2).ok_or("missing two VLANs")?;
    let learned = VtpDeleteVlanProbe::from_learned_database(
        mac(1)?,
        b"LAB",
        8,
        UPDATER,
        two_vlans,
        VtpDeleteMode::One(37),
        lim,
    )?;
    assert_eq!(learned.revision(), 9);
    assert_summary_digest(learned.frames())?;
    assert!(
        VtpDeleteVlanProbe::from_learned_database(
            mac(1)?,
            b"LAB",
            u32::MAX,
            UPDATER,
            two_vlans,
            VtpDeleteMode::One(37),
            lim,
        )
        .is_err()
    );
    let def = VtpEthernetVlan::new(1, b"default")?;
    for (db, mode) in [
        (vec![def.clone(), def.clone()], VtpDeleteMode::One(1)),
        (vec![def.clone()], VtpDeleteMode::One(37)),
        (vec![def], VtpDeleteMode::AllUserVlans),
    ] {
        assert!(VtpDeleteVlanProbe::new(mac(1)?, b"LAB", 9, UPDATER, &db, mode, lim).is_err());
    }
    Ok(())
}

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
fn acquisition_plan_followers_zero_follower_and_rejections() -> Result<(), Box<dyn Error>> {
    let source = mac(9)?;
    let VtpDatabaseAcquisitionPlan::Collect(mut acq) =
        VtpDatabaseAcquisitionPlan::from_summary(source, &summary_frame(1, 17, 2))?
    else {
        return Err("summary unexpectedly required a request".into());
    };
    assert!(
        acq.accept_subset(source, &subset_frame(1, 17, 2, vec![fddi_record()]))?
            .is_none()
    );
    let snapshot = acq
        .accept_subset(source, &subset_frame(1, 17, 1, vec![default_record()]))?
        .ok_or("complete follower set did not produce a snapshot")?;
    assert_eq!(
        (snapshot.version(), snapshot.revision()),
        (VtpVersion::One, 17)
    );
    assert_eq!(
        snapshot
            .vlans()
            .iter()
            .map(VtpEthernetVlan::id)
            .collect::<Vec<_>>(),
        [1, 1002]
    );
    let retained = snapshot.vlans().get(1).ok_or("missing FDDI VLAN")?;
    assert_eq!(
        (
            retained.status(),
            retained.vlan_type(),
            retained.mtu(),
            retained.said()
        ),
        (1, 2, 4352, 100_010)
    );
    assert_eq!(retained.tlvs(), fddi_record().tlvs.as_slice());

    let VtpDatabaseAcquisitionPlan::Request { start_value, .. } =
        VtpDatabaseAcquisitionPlan::from_summary(source, &summary_frame(2, 4, 0))?
    else {
        return Err("zero-follower summary did not plan a request".into());
    };
    assert_eq!(start_value, 1);

    let VtpDatabaseAcquisitionPlan::Collect(mut strict) =
        VtpDatabaseAcquisitionPlan::from_summary(source, &summary_frame(2, 4, 2))?
    else {
        return Err("expected collection plan".into());
    };
    let subset = subset_frame(2, 4, 1, vec![default_record()]);
    assert!(strict.accept_subset(mac(10)?, &subset).is_err());
    assert!(strict.accept_subset(source, &subset)?.is_none());
    assert!(strict.accept_subset(source, &subset).is_err());
    Ok(())
}

#[test]
fn transaction_from_snapshot_round_trips_version_and_record_fields() -> Result<(), Box<dyn Error>> {
    let source = mac(9)?;
    let VtpDatabaseAcquisitionPlan::Collect(mut acq) =
        VtpDatabaseAcquisitionPlan::from_summary(source, &summary_frame(1, 17, 1))?
    else {
        return Err("expected collection plan".into());
    };
    let snapshot = acq
        .accept_subset(source, &subset_frame(1, 17, 1, vec![fddi_record()]))?
        .ok_or("snapshot")?;
    let probe = VtpAddVlanTransactionProbe::from_snapshot(
        source,
        UPDATER,
        &snapshot,
        VtpEthernetVlan::new(37, b"AUDIT")?,
        limits()?,
    )?;
    assert_eq!(probe.version(), VtpVersion::One);
    let [_, subset_wire] = probe.frames();
    let decoded = decode_frames(&[subset_wire.as_slice()], probe.limits())?;
    let Some(VtpEvidence::Message(message)) =
        decoded.observations().first().map(VtpObservation::evidence)
    else {
        return Err("subset did not decode".into());
    };
    assert_eq!(message.version(), 1);
    let VtpMessageKind::Subset { vlans, .. } = message.kind() else {
        return Err("expected subset".into());
    };
    let fddi = vlans
        .iter()
        .find(|vlan| vlan.id() == 1002)
        .ok_or("missing FDDI record")?;
    assert_eq!(
        (fddi.status(), fddi.vlan_type(), fddi.mtu(), fddi.said()),
        (1, 2, 4352, 100_010)
    );
    assert_eq!(fddi.tlvs(), fddi_record().tlvs.as_slice());
    Ok(())
}

#[test]
fn acquisition_monitor_completes_snapshot_and_builds_typed_request() -> Result<(), Box<dyn Error>> {
    let (peer, local, lim) = (mac(2)?, mac(1)?, limits()?);
    let monitor = VtpDatabaseAcquisitionMonitor::new(peer, b"PRIVATE-DOMAIN", lim)?;
    let subset_v2 = fixture::change(fixture::SUBSET, 22, 2)?;
    let mut link = support::Link::new(
        vec![
            fixture::event(fixture::SUMMARY)?,
            fixture::event(&subset_v2)?,
        ],
        Some(0),
    )?;
    let complete = monitor.run(&mut link, &AtomicBool::new(false))?;
    let snapshot = complete.snapshot().ok_or("missing complete snapshot")?;
    assert_eq!(
        (
            snapshot.source_mac(),
            snapshot.domain(),
            snapshot.revision()
        ),
        (peer, &b"PRIVATE-DOMAIN"[..], 0x0102_0304)
    );
    assert_eq!(
        snapshot
            .vlans()
            .iter()
            .map(VtpEthernetVlan::id)
            .collect::<Vec<_>>(),
        [37, 84]
    );

    let no_followers = fixture::change(fixture::SUMMARY, 24, 0)?;
    let mut req_link = support::Link::new(vec![fixture::event(&no_followers)?], Some(0))?;
    let needs_request = monitor.run(&mut req_link, &AtomicBool::new(false))?;
    let scope = needs_request.request().ok_or("missing request scope")?;
    let request = VtpDatabaseRequestProbe::new(local, scope.clone(), lim)?;
    let decoded = decode_frames(&[request.frame()], lim)?;
    let Some(VtpEvidence::Message(message)) =
        decoded.observations().first().map(VtpObservation::evidence)
    else {
        return Err("request did not decode".into());
    };
    assert_eq!(message.domain(), b"PRIVATE-DOMAIN");
    assert!(matches!(
        message.kind(),
        VtpMessageKind::Request { start_value: 1 }
    ));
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

#[test]
fn vtp_request_zero_start_and_superseded_summary_recovery() -> Result<(), Box<dyn Error>> {
    let (source, peer) = (mac(1)?, mac(9)?);
    let lim = Limits::new(Duration::from_millis(250), 32, 65_536)?;

    let request =
        VtpDatabaseRequestProbe::from_fields(source, peer, VtpVersion::Two, b"LAB", 5, 0, lim)?;
    assert_eq!(request.start_value(), 0);
    assert!(!format!("{request:?}").contains("frame: ["));
    assert!(matches!(
        VtpDatabaseRequestProbe::from_fields(source, peer, VtpVersion::Two, b"", 5, 0, lim),
        Err(VtpProbeError::InvalidDomain)
    ));

    let default_vlan = VtpEthernetVlan::new(1, b"default")?;
    let added = VtpEthernetVlan::new(37, b"USERS")?;
    let first = VtpAddVlanTransactionProbe::from_learned_database(
        peer,
        b"LAB",
        8,
        Ipv4Addr::new(192, 0, 2, 1),
        std::slice::from_ref(&default_vlan),
        added.clone(),
        lim,
    )?;
    let second = VtpAddVlanTransactionProbe::from_learned_database(
        peer,
        b"LAB",
        9,
        Ipv4Addr::new(192, 0, 2, 1),
        std::slice::from_ref(&default_vlan),
        added,
        lim,
    )?;
    let [first_summary, _] = first.frames();
    let [second_summary, second_subset] = second.frames();
    let mut link = support::Link::new(
        vec![
            fixture::event(&[0xff; 60])?,
            fixture::event(first_summary)?,
            fixture::event(second_summary)?,
            fixture::event(second_subset)?,
            ReceiveEvent::TimedOut,
        ],
        Some(0),
    )?;
    let report = VtpDatabaseAcquisitionMonitor::new(peer, b"LAB", lim)?.run_until(
        &mut link,
        &AtomicBool::new(false),
        std::time::Instant::now() + Duration::from_millis(250),
    )?;
    assert_eq!(
        (report.unmatched_packets(), report.rejected_messages()),
        (1, 0)
    );
    assert_eq!(
        report
            .snapshot()
            .ok_or("expected superseded snapshot")?
            .revision(),
        10
    );
    assert!(!format!("{report:?}").contains("summary: RunSummary"));
    Ok(())
}
