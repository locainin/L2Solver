use std::{error::Error, net::Ipv4Addr, sync::atomic::AtomicBool, time::Duration};

use l2_active::{
    Limits, ReceiveEvent,
    switching::vtp::{
        VtpAddVlanTransactionProbe, VtpDatabaseAcquisitionMonitor, VtpDatabaseAcquisitionPlan,
        VtpDatabaseRequestProbe, VtpEthernetVlan, VtpEvidence, VtpMessageKind, VtpObservation,
        VtpProbeError, VtpVersion,
    },
};

use super::super::fixture;
use super::helpers::{
    UPDATER, decode_frames, default_record, fddi_record, limits, mac, subset_frame, summary_frame,
};
use crate::support;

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
