use std::{error::Error, net::Ipv4Addr, sync::atomic::AtomicBool, time::Duration};

use l2_active::{
    Limits, ReceiveEvent,
    switching::vtp::{
        VtpDeleteMode, VtpDeleteVlanProbe, VtpEthernetVlan, VtpEvidence, VtpMessageKind,
        VtpMonitor, VtpObservation, VtpReport, VtpVlan,
    },
};
use l2_codecs::switching::{VtpFrame, VtpKind, VtpVlanRecord, VtpVlanTlv};
use l2_core::MacAddress;
use md5::{Digest, Md5};

use super::super::fixture;
use crate::support;

pub(super) const UPDATER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);

pub(super) fn limits() -> Result<Limits, Box<dyn Error>> {
    Ok(Limits::new(Duration::from_secs(1), 32, 65_536)?)
}

pub(super) fn mac(last: u8) -> Result<MacAddress, Box<dyn Error>> {
    Ok(MacAddress::new([2, 0, 0, 0, 0, last])?)
}

pub(super) fn decode_frames(frames: &[&[u8]], lim: Limits) -> Result<VtpReport, Box<dyn Error>> {
    let mut events: Vec<ReceiveEvent> = frames
        .iter()
        .map(|frame| fixture::event(frame))
        .collect::<Result<_, _>>()?;
    events.push(ReceiveEvent::TimedOut);
    let mut link = support::Link::new(events, Some(0))?;
    Ok(VtpMonitor::new(lim).run(&mut link, &AtomicBool::new(false))?)
}

pub(super) fn summary_frame(version: u8, revision: u32, followers: u8) -> VtpFrame {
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

pub(super) fn subset_frame(
    version: u8,
    revision: u32,
    sequence: u8,
    vlans: Vec<VtpVlanRecord>,
) -> VtpFrame {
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

pub(super) fn fddi_record() -> VtpVlanRecord {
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

pub(super) fn default_record() -> VtpVlanRecord {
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

pub(super) fn assert_summary_digest(frames: &[Vec<u8>; 2]) -> Result<(), Box<dyn Error>> {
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

pub(super) fn vlan_ids(vlans: &[VtpEthernetVlan]) -> Vec<u16> {
    vlans.iter().map(VtpEthernetVlan::id).collect()
}

pub(super) fn assert_database_frames(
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

pub(super) fn assert_delete_variants_and_rejections(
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
