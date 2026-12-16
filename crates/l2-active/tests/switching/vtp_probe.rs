use std::{error::Error, net::Ipv4Addr, sync::atomic::AtomicBool, time::Duration};

use l2_active::{
    Limits, ReceiveEvent,
    switching::vtp::{
        VTP_ADD_SENDS, VTP_DATABASE_SENDS, VTP_DELETE_SENDS, VtpAddVlanProbe,
        VtpAddVlanTransactionProbe, VtpDatabaseAcquisitionPlan, VtpDeleteMode, VtpDeleteVlanProbe,
        VtpEthernetVlan, VtpEvidence, VtpMessageKind, VtpVersion,
    },
};
use l2_codecs::switching::{VtpFrame, VtpKind, VtpVlanRecord, VtpVlanTlv};
use l2_onpath::MacAddress;
use md5::{Digest, Md5};

use crate::{fixture, support};

fn probe() -> Result<VtpAddVlanProbe, Box<dyn Error>> {
    Ok(VtpAddVlanProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        b"LAB",
        0x0102_0305,
        37,
        b"REDTEAM",
        Limits::new(Duration::from_secs(1), 32, 65_536)?,
    )?)
}

#[test]
fn add_vlan_probe_encodes_decodable_typed_subset() -> Result<(), Box<dyn Error>> {
    let probe = probe()?;
    assert_eq!(probe.domain(), b"LAB");
    assert_eq!(probe.revision(), 0x0102_0305);
    assert_eq!(probe.vlan_id(), 37);
    assert_eq!(probe.vlan_name(), b"REDTEAM");
    assert_eq!(VTP_ADD_SENDS, 3);

    let mut link = support::Link::new(
        vec![fixture::event(probe.frame())?, ReceiveEvent::TimedOut],
        Some(0),
    )?;
    let report = l2_active::switching::vtp::VtpMonitor::new(probe.limits())
        .run(&mut link, &AtomicBool::new(false))?;
    let VtpEvidence::Message(message) = report
        .observations()
        .first()
        .ok_or("missing encoded subset")?
        .evidence()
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
    assert_eq!((vlan.id(), vlan.status(), vlan.vlan_type()), (37, 0, 1));
    assert_eq!((vlan.mtu(), vlan.said()), (1500, 100_037));
    assert_eq!(vlan.name(), b"REDTEAM");
    Ok(())
}

#[test]
fn add_vlan_probe_sends_exactly_three_and_collects_peer_claims() -> Result<(), Box<dyn Error>> {
    let probe = probe()?;
    let mut link = support::Link::new(
        vec![fixture::event(fixture::SUMMARY)?, ReceiveEvent::TimedOut],
        Some(0),
    )?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(link.sent.len(), usize::from(VTP_ADD_SENDS));
    assert!(link.sent.iter().all(|frame| frame == probe.frame()));
    assert_eq!(report.observations().len(), 1);
    Ok(())
}

#[test]
fn add_vlan_probe_rejects_unusable_fields() -> Result<(), Box<dyn Error>> {
    let limits = Limits::new(Duration::from_secs(1), 32, 65_536)?;
    let mac = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    for (domain, vlan, name) in [
        (&b""[..], 37, &b"REDTEAM"[..]),
        (&b"LAB"[..], 0, &b"REDTEAM"[..]),
        (&b"LAB"[..], 4095, &b"REDTEAM"[..]),
        (&b"LAB"[..], 37, &b""[..]),
        (&b"LAB"[..], 37, &[0xff][..]),
    ] {
        assert!(VtpAddVlanProbe::new(mac, domain, 1, vlan, name, limits).is_err());
    }
    assert!(VtpAddVlanProbe::new(mac, b"LAB", 0, 37, b"REDTEAM", limits).is_err());
    Ok(())
}

fn add_transaction_probe() -> Result<VtpAddVlanTransactionProbe, Box<dyn Error>> {
    let current = [
        VtpEthernetVlan::new(1, b"default")?,
        VtpEthernetVlan::new(38, b"RETAIN")?,
        VtpEthernetVlan::new(1002, b"fddi-default")?,
    ];
    Ok(VtpAddVlanTransactionProbe::from_learned_database(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        b"LAB",
        8,
        Ipv4Addr::new(192, 0, 2, 10),
        &current,
        VtpEthernetVlan::new(37, b"AUDIT")?,
        Limits::new(Duration::from_secs(1), 32, 65_536)?,
    )?)
}

#[test]
fn add_transaction_advertises_complete_higher_revision_database() -> Result<(), Box<dyn Error>> {
    let probe = add_transaction_probe()?;
    assert_eq!(probe.learned_revision(), 8);
    assert_eq!(probe.revision(), 9);
    assert_eq!(probe.added_vlan().id(), 37);
    assert_eq!(
        probe
            .advertised_vlans()
            .iter()
            .map(VtpEthernetVlan::id)
            .collect::<Vec<_>>(),
        [1, 37, 38, 1002]
    );

    let summary_frame = probe.frames().first().ok_or("missing summary frame")?;
    let subset_frame = probe.frames().get(1).ok_or("missing subset frame")?;
    let mut link = support::Link::new(
        vec![
            fixture::event(summary_frame)?,
            fixture::event(subset_frame)?,
            ReceiveEvent::TimedOut,
        ],
        Some(0),
    )?;
    let report = l2_active::switching::vtp::VtpMonitor::new(probe.limits())
        .run(&mut link, &AtomicBool::new(false))?;
    let summary = report.observations().first().ok_or("missing summary")?;
    assert!(matches!(
        summary.evidence(),
        VtpEvidence::Message(message)
            if matches!(message.kind(), VtpMessageKind::Summary { revision: 9, followers: 1, updater } if *updater == Ipv4Addr::new(192, 0, 2, 10))
    ));
    let VtpEvidence::Message(message) = report
        .observations()
        .get(1)
        .ok_or("missing subset")?
        .evidence()
    else {
        return Err("subset did not decode".into());
    };
    let VtpMessageKind::Subset {
        revision, vlans, ..
    } = message.kind()
    else {
        return Err("expected subset".into());
    };
    assert_eq!(*revision, 9);
    assert_eq!(
        vlans
            .iter()
            .map(l2_active::switching::vtp::VtpVlan::id)
            .collect::<Vec<_>>(),
        [1, 37, 38, 1002]
    );
    assert_summary_digest(probe.frames())?;
    Ok(())
}

#[test]
fn add_transaction_sends_summary_then_complete_subset_once() -> Result<(), Box<dyn Error>> {
    let probe = add_transaction_probe()?;
    let mut link = support::Link::new(vec![ReceiveEvent::TimedOut], Some(0))?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(link.sent, probe.frames());
    assert_eq!(
        report.summary().sent_packets(),
        u32::from(VTP_DATABASE_SENDS)
    );
    Ok(())
}

#[test]
fn add_transaction_rejects_duplicate_and_revision_overflow() -> Result<(), Box<dyn Error>> {
    let limits = Limits::new(Duration::from_secs(1), 32, 65_536)?;
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let current = [VtpEthernetVlan::new(37, b"EXISTING")?];
    let added = VtpEthernetVlan::new(37, b"AUDIT")?;
    assert!(
        VtpAddVlanTransactionProbe::from_learned_database(
            source,
            b"LAB",
            8,
            Ipv4Addr::new(192, 0, 2, 10),
            &current,
            added.clone(),
            limits,
        )
        .is_err()
    );
    assert!(
        VtpAddVlanTransactionProbe::from_learned_database(
            source,
            b"LAB",
            u32::MAX,
            Ipv4Addr::new(192, 0, 2, 10),
            &[VtpEthernetVlan::new(1, b"default")?],
            added,
            limits,
        )
        .is_err()
    );
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the acquisition regression keeps the complete two-follower transaction visible"
)]
fn acquisition_collects_all_declared_followers_and_preserves_records() -> Result<(), Box<dyn Error>>
{
    let source = MacAddress::new([2, 0, 0, 0, 0, 9])?;
    let summary = VtpFrame {
        version: 1,
        domain: b"LAB".to_vec(),
        kind: VtpKind::Summary {
            revision: 17,
            followers: 2,
            updater: Ipv4Addr::new(192, 0, 2, 10),
            timestamp: [0; 12],
            md5_digest: [0; 16],
        },
    };
    let VtpDatabaseAcquisitionPlan::Collect(mut acquisition) =
        VtpDatabaseAcquisitionPlan::from_summary(source, &summary)?
    else {
        return Err("summary unexpectedly required a request".into());
    };
    let fddi = VtpVlanRecord {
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
    };
    let ethernet = VtpVlanRecord {
        id: 1,
        status: 0,
        vlan_type: 1,
        mtu: 1500,
        said: 100_001,
        name: b"default".to_vec(),
        tlvs: Vec::new(),
    };
    let second = VtpFrame {
        version: 1,
        domain: b"LAB".to_vec(),
        kind: VtpKind::Subset {
            revision: 17,
            sequence: 2,
            vlans: vec![fddi],
        },
    };
    assert!(acquisition.accept_subset(source, &second)?.is_none());
    let first = VtpFrame {
        version: 1,
        domain: b"LAB".to_vec(),
        kind: VtpKind::Subset {
            revision: 17,
            sequence: 1,
            vlans: vec![ethernet],
        },
    };
    let snapshot = acquisition
        .accept_subset(source, &first)?
        .ok_or("complete follower set did not produce a snapshot")?;
    assert_eq!(snapshot.version(), VtpVersion::One);
    assert_eq!(snapshot.revision(), 17);
    assert_eq!(
        snapshot
            .vlans()
            .iter()
            .map(VtpEthernetVlan::id)
            .collect::<Vec<_>>(),
        [1, 1002]
    );
    let retained = snapshot
        .vlans()
        .get(1)
        .ok_or("missing retained FDDI VLAN")?;
    assert_eq!((retained.status(), retained.vlan_type()), (1, 2));
    assert_eq!((retained.mtu(), retained.said()), (4352, 100_010));
    assert_eq!(
        retained.tlvs(),
        &[VtpVlanTlv {
            tag: 8,
            values: vec![0x1234]
        }]
    );
    Ok(())
}

#[test]
fn acquisition_requests_a_declared_database_when_summary_has_no_followers()
-> Result<(), Box<dyn Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 9])?;
    let summary = VtpFrame {
        version: 2,
        domain: b"LAB".to_vec(),
        kind: VtpKind::Summary {
            revision: 4,
            followers: 0,
            updater: Ipv4Addr::new(192, 0, 2, 10),
            timestamp: [0; 12],
            md5_digest: [0; 16],
        },
    };
    let VtpDatabaseAcquisitionPlan::Request { start_value, .. } =
        VtpDatabaseAcquisitionPlan::from_summary(source, &summary)?
    else {
        return Err("zero-follower summary did not plan a request".into());
    };
    assert_eq!(start_value, 1);
    Ok(())
}

#[test]
fn acquisition_rejects_mixed_sources_and_duplicate_sequences() -> Result<(), Box<dyn Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 9])?;
    let other = MacAddress::new([2, 0, 0, 0, 0, 10])?;
    let summary = VtpFrame {
        version: 2,
        domain: b"LAB".to_vec(),
        kind: VtpKind::Summary {
            revision: 4,
            followers: 2,
            updater: Ipv4Addr::new(192, 0, 2, 10),
            timestamp: [0; 12],
            md5_digest: [0; 16],
        },
    };
    let VtpDatabaseAcquisitionPlan::Collect(mut acquisition) =
        VtpDatabaseAcquisitionPlan::from_summary(source, &summary)?
    else {
        return Err("expected collection plan".into());
    };
    let subset = VtpFrame {
        version: 2,
        domain: b"LAB".to_vec(),
        kind: VtpKind::Subset {
            revision: 4,
            sequence: 1,
            vlans: vec![VtpVlanRecord {
                id: 1,
                status: 0,
                vlan_type: 1,
                mtu: 1500,
                said: 100_001,
                name: b"default".to_vec(),
                tlvs: Vec::new(),
            }],
        },
    };
    assert!(acquisition.accept_subset(other, &subset).is_err());
    assert!(acquisition.accept_subset(source, &subset)?.is_none());
    assert!(acquisition.accept_subset(source, &subset).is_err());
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the fidelity regression verifies every retained VTP record field in one transaction"
)]
fn transaction_from_snapshot_round_trips_version_and_full_record_fields()
-> Result<(), Box<dyn Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 9])?;
    let summary = VtpFrame {
        version: 1,
        domain: b"LAB".to_vec(),
        kind: VtpKind::Summary {
            revision: 17,
            followers: 1,
            updater: Ipv4Addr::new(192, 0, 2, 10),
            timestamp: [0; 12],
            md5_digest: [0; 16],
        },
    };
    let VtpDatabaseAcquisitionPlan::Collect(mut acquisition) =
        VtpDatabaseAcquisitionPlan::from_summary(source, &summary)?
    else {
        return Err("expected collection plan".into());
    };
    let subset = VtpFrame {
        version: 1,
        domain: b"LAB".to_vec(),
        kind: VtpKind::Subset {
            revision: 17,
            sequence: 1,
            vlans: vec![VtpVlanRecord {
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
            }],
        },
    };
    let snapshot = acquisition
        .accept_subset(source, &subset)?
        .ok_or("snapshot")?;
    let probe = VtpAddVlanTransactionProbe::from_snapshot(
        source,
        Ipv4Addr::new(192, 0, 2, 10),
        &snapshot,
        VtpEthernetVlan::new(37, b"AUDIT")?,
        Limits::new(Duration::from_secs(1), 32, 65_536)?,
    )?;
    assert_eq!(probe.version(), VtpVersion::One);
    let frame = probe.frames().get(1).ok_or("missing subset frame")?;
    let mut link = support::Link::new(
        vec![fixture::event(frame)?, ReceiveEvent::TimedOut],
        Some(0),
    )?;
    let report = l2_active::switching::vtp::VtpMonitor::new(probe.limits())
        .run(&mut link, &AtomicBool::new(false))?;
    let VtpEvidence::Message(message) = report
        .observations()
        .first()
        .ok_or("observation")?
        .evidence()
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
    assert_eq!(
        fddi.tlvs(),
        &[VtpVlanTlv {
            tag: 8,
            values: vec![0x1234]
        }]
    );
    Ok(())
}

fn delete_probe(mode: VtpDeleteMode) -> Result<VtpDeleteVlanProbe, Box<dyn Error>> {
    let current = [
        VtpEthernetVlan::new(1, b"default")?,
        VtpEthernetVlan::new(37, b"AUDIT")?,
        VtpEthernetVlan::new(38, b"RETAIN")?,
        VtpEthernetVlan::new(1002, b"fddi-default")?,
    ];
    Ok(VtpDeleteVlanProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        b"LAB",
        9,
        Ipv4Addr::new(192, 0, 2, 10),
        &current,
        mode,
        Limits::new(Duration::from_secs(1), 32, 65_536)?,
    )?)
}

#[test]
fn delete_one_encodes_digest_consistent_summary_and_complete_subset() -> Result<(), Box<dyn Error>>
{
    let probe = delete_probe(VtpDeleteMode::One(37))?;
    assert_eq!(probe.domain(), b"LAB");
    assert_eq!(probe.revision(), 9);
    assert_eq!(probe.updater(), Ipv4Addr::new(192, 0, 2, 10));
    assert_eq!(probe.mode(), VtpDeleteMode::One(37));
    assert_eq!(
        probe
            .retained_vlans()
            .iter()
            .map(VtpEthernetVlan::id)
            .collect::<Vec<_>>(),
        [1, 38, 1002]
    );
    assert_eq!(probe.frames().len(), usize::from(VTP_DELETE_SENDS));
    let summary_frame = probe.frames().first().ok_or("missing summary frame")?;
    let subset_frame = probe.frames().get(1).ok_or("missing subset frame")?;
    assert_eq!(summary_frame.len(), subset_frame.len());

    let mut link = support::Link::new(
        vec![
            fixture::event(summary_frame)?,
            fixture::event(subset_frame)?,
            ReceiveEvent::TimedOut,
        ],
        Some(0),
    )?;
    let report = l2_active::switching::vtp::VtpMonitor::new(probe.limits())
        .run(&mut link, &AtomicBool::new(false))?;
    let summary = report.observations().first().ok_or("missing summary")?;
    let subset = report.observations().get(1).ok_or("missing subset")?;
    assert!(matches!(
        summary.evidence(),
        VtpEvidence::Message(message)
            if matches!(message.kind(), VtpMessageKind::Summary { revision: 9, followers: 1, updater } if *updater == Ipv4Addr::new(192, 0, 2, 10))
    ));
    let VtpEvidence::Message(message) = subset.evidence() else {
        return Err("subset did not decode".into());
    };
    let VtpMessageKind::Subset {
        revision,
        sequence,
        vlans,
    } = message.kind()
    else {
        return Err("expected subset".into());
    };
    assert_eq!((*revision, *sequence), (9, 1));
    assert_eq!(
        vlans
            .iter()
            .map(l2_active::switching::vtp::VtpVlan::id)
            .collect::<Vec<_>>(),
        [1, 38, 1002]
    );
    assert_summary_digest(probe.frames())?;
    Ok(())
}

#[test]
fn delete_all_user_vlans_preserves_only_default_ids() -> Result<(), Box<dyn Error>> {
    let probe = delete_probe(VtpDeleteMode::AllUserVlans)?;
    assert_eq!(
        probe
            .retained_vlans()
            .iter()
            .map(VtpEthernetVlan::id)
            .collect::<Vec<_>>(),
        [1, 1002]
    );
    assert_summary_digest(probe.frames())?;
    Ok(())
}

#[test]
fn delete_transaction_plans_the_revision_after_the_learned_database() -> Result<(), Box<dyn Error>>
{
    let limits = Limits::new(Duration::from_secs(1), 32, 65_536)?;
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let current = [
        VtpEthernetVlan::new(1, b"default")?,
        VtpEthernetVlan::new(37, b"AUDIT")?,
    ];
    let probe = VtpDeleteVlanProbe::from_learned_database(
        source,
        b"LAB",
        8,
        Ipv4Addr::new(192, 0, 2, 10),
        &current,
        VtpDeleteMode::One(37),
        limits,
    )?;
    assert_eq!(probe.revision(), 9);
    assert_summary_digest(probe.frames())?;
    assert!(
        VtpDeleteVlanProbe::from_learned_database(
            source,
            b"LAB",
            u32::MAX,
            Ipv4Addr::new(192, 0, 2, 10),
            &current,
            VtpDeleteMode::One(37),
            limits,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn delete_transaction_sends_summary_then_subset_once() -> Result<(), Box<dyn Error>> {
    let probe = delete_probe(VtpDeleteMode::One(37))?;
    let mut link = support::Link::new(vec![ReceiveEvent::TimedOut], Some(0))?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(link.sent, probe.frames());
    assert_eq!(report.summary().sent_packets(), u32::from(VTP_DELETE_SENDS));
    Ok(())
}

#[test]
fn delete_rejects_ambiguous_or_non_mutating_databases() -> Result<(), Box<dyn Error>> {
    let limits = Limits::new(Duration::from_secs(1), 32, 65_536)?;
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let vlan = VtpEthernetVlan::new(1, b"default")?;
    assert!(
        VtpDeleteVlanProbe::new(
            source,
            b"LAB",
            9,
            Ipv4Addr::new(192, 0, 2, 10),
            &[vlan.clone(), vlan.clone()],
            VtpDeleteMode::One(1),
            limits,
        )
        .is_err()
    );
    assert!(
        VtpDeleteVlanProbe::new(
            source,
            b"LAB",
            9,
            Ipv4Addr::new(192, 0, 2, 10),
            std::slice::from_ref(&vlan),
            VtpDeleteMode::One(37),
            limits,
        )
        .is_err()
    );
    assert!(
        VtpDeleteVlanProbe::new(
            source,
            b"LAB",
            9,
            Ipv4Addr::new(192, 0, 2, 10),
            &[vlan],
            VtpDeleteMode::AllUserVlans,
            limits,
        )
        .is_err()
    );
    Ok(())
}

fn assert_summary_digest(frames: &[Vec<u8>; 2]) -> Result<(), Box<dyn Error>> {
    const ETHERNET_HEADER: usize = 14;
    const SNAP_HEADER: usize = 8;
    const SUMMARY_LEN: usize = 72;
    const SUBSET_HEADER: usize = 40;
    let summary_start = ETHERNET_HEADER + SNAP_HEADER;
    let summary_end = summary_start + SUMMARY_LEN;
    let summary_frame = frames.first().ok_or("missing summary frame")?;
    let subset_frame = frames.get(1).ok_or("missing subset frame")?;
    let mut summary = summary_frame
        .get(summary_start..summary_end)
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
        .get(ETHERNET_HEADER + SNAP_HEADER + SUBSET_HEADER..ETHERNET_HEADER + subset_payload_len)
        .ok_or("short subset")?;
    let mut input = Vec::new();
    input.extend_from_slice(&[0; 16]);
    input.extend_from_slice(&summary);
    input.extend_from_slice(records);
    input.extend_from_slice(&[0; 16]);
    assert_eq!(digest, <[u8; 16]>::from(Md5::digest(input)));
    Ok(())
}
