use std::{error::Error, net::Ipv4Addr, sync::atomic::AtomicBool};

use l2_active::{ArpProbe, ArpReport, NeighborStatus, ReceiveEvent, StopReason};
use l2_core::MacAddress;

use super::fixture::{
    LOCAL_IP, LOCAL_MAC, Link, OTHER_MAC, REMOTE_MAC, TARGET_IP, captured, identity, probe, reply,
};

#[test]
fn exact_correlated_reply_is_retained_as_an_observation() -> Result<(), Box<dyn Error>> {
    let frame = captured(
        reply(REMOTE_MAC, TARGET_IP, LOCAL_IP),
        Some(identity()?),
        60,
    )?;
    let mut link = Link::new(vec![ReceiveEvent::Frame(frame)], Some(0))?;
    let probe = probe(Some(REMOTE_MAC), 10, 1024)?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), NeighborStatus::Observed);
    assert_eq!(report.summary().stop_reason(), StopReason::Deadline);
    assert_eq!(
        report
            .observations()
            .first()
            .ok_or("missing observation")?
            .mac()
            .bytes(),
        REMOTE_MAC
    );
    assert_eq!(
        report.expected_match(
            report
                .observations()
                .first()
                .ok_or("missing observation")?
                .mac()
        ),
        Some(true)
    );
    assert_eq!(report.summary().sent_packets(), 1);
    assert_eq!(report.summary().sent_bytes(), 60);
    assert_eq!(report.summary().received_packets(), 1);
    assert_eq!(report.summary().received_bytes(), 60);
    assert_eq!(
        link.sent.first().ok_or("missing send")?.as_slice(),
        probe.frame()
    );
    Ok(())
}

#[test]
fn mismatched_identity_is_reported_as_a_scoped_observation() -> Result<(), Box<dyn Error>> {
    let frame = captured(reply(OTHER_MAC, TARGET_IP, LOCAL_IP), Some(identity()?), 60)?;
    let mut link = Link::new(vec![ReceiveEvent::Frame(frame)], Some(0))?;
    let report = probe(Some(REMOTE_MAC), 10, 1024)?.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), NeighborStatus::UnexpectedIdentity);
    assert_eq!(
        report.expected_match(
            report
                .observations()
                .first()
                .ok_or("missing observation")?
                .mac()
        ),
        Some(false)
    );
    Ok(())
}

#[test]
fn unrelated_target_ip_reply_is_not_attributed() -> Result<(), Box<dyn Error>> {
    let wrong_target = captured(
        reply(REMOTE_MAC, Ipv4Addr::new(192, 0, 2, 99), LOCAL_IP),
        Some(identity()?),
        60,
    )?;
    let mut link = Link::new(vec![ReceiveEvent::Frame(wrong_target)], None)?;
    let report = probe(None, 10, 1024)?.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), NeighborStatus::Inconclusive);
    assert!(report.observations().is_empty());
    assert_eq!(report.summary().received_packets(), 1);
    assert_eq!(report.summary().received_bytes(), 60);
    Ok(())
}

#[test]
fn repeated_reply_is_deduplicated_without_fabricating_freshness() -> Result<(), Box<dyn Error>> {
    let mut link = Link::new(
        vec![
            ReceiveEvent::Frame(captured(
                reply(REMOTE_MAC, TARGET_IP, LOCAL_IP),
                Some(identity()?),
                60,
            )?),
            ReceiveEvent::Frame(captured(
                reply(REMOTE_MAC, TARGET_IP, LOCAL_IP),
                Some(identity()?),
                60,
            )?),
        ],
        Some(0),
    )?;
    let report = probe(None, 10, 1024)?.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.observations().len(), 1);
    assert!(!report.has_conflicting_identities());
    assert_eq!(report.summary().received_packets(), 2);
    Ok(())
}

#[test]
fn two_distinct_mac_claims_are_reported_even_without_an_expected_identity()
-> Result<(), Box<dyn Error>> {
    let mut link = Link::new(
        vec![
            ReceiveEvent::Frame(captured(
                reply(REMOTE_MAC, TARGET_IP, LOCAL_IP),
                Some(identity()?),
                60,
            )?),
            ReceiveEvent::Frame(captured(
                reply(OTHER_MAC, TARGET_IP, LOCAL_IP),
                Some(identity()?),
                60,
            )?),
        ],
        Some(0),
    )?;
    let report = probe(None, 10, 1024)?.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.observations().len(), 2);
    assert!(report.has_conflicting_identities());
    assert_eq!(report.status(), NeighborStatus::Observed);
    Ok(())
}

#[test]
fn unexpected_arp_identity_takes_precedence_in_either_observation_order()
-> Result<(), Box<dyn Error>> {
    for claims in [[REMOTE_MAC, OTHER_MAC], [OTHER_MAC, REMOTE_MAC]] {
        let events = claims
            .into_iter()
            .map(|mac| {
                captured(reply(mac, TARGET_IP, LOCAL_IP), Some(identity()?), 60)
                    .map(ReceiveEvent::Frame)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut link = Link::new(events, Some(0))?;
        let report = probe(Some(REMOTE_MAC), 10, 1024)?.run(&mut link, &AtomicBool::new(false))?;
        assert_eq!(report.status(), NeighborStatus::UnexpectedIdentity);
        assert!(report.has_conflicting_identities());
    }
    Ok(())
}

#[test]
fn broadcast_reply_is_supported_when_arp_target_fields_match() -> Result<(), Box<dyn Error>> {
    let mut bytes = reply(REMOTE_MAC, TARGET_IP, LOCAL_IP);
    bytes
        .get_mut(..6)
        .ok_or("missing destination")?
        .copy_from_slice(&[0xff; 6]);
    let mut link = Link::new(
        vec![ReceiveEvent::Frame(captured(bytes, Some(identity()?), 60)?)],
        Some(0),
    )?;
    let report = probe(None, 10, 1024)?.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), NeighborStatus::Observed);
    Ok(())
}

#[test]
fn malformed_wrong_operation_and_mismatched_hardware_are_ignored() -> Result<(), Box<dyn Error>> {
    let mut bad_operation = reply(REMOTE_MAC, TARGET_IP, LOCAL_IP);
    *bad_operation.get_mut(21).ok_or("missing operation")? = 1;
    let mut bad_source = reply(REMOTE_MAC, TARGET_IP, LOCAL_IP);
    *bad_source.get_mut(11).ok_or("missing source")? ^= 1;
    let mut bad_target = reply(REMOTE_MAC, TARGET_IP, LOCAL_IP);
    *bad_target.get_mut(37).ok_or("missing target hardware")? ^= 1;
    let events = [vec![0; 13], bad_operation, bad_source, bad_target]
        .into_iter()
        .map(|bytes| {
            let len = u32::try_from(bytes.len())?;
            Ok(ReceiveEvent::Frame(captured(
                bytes,
                Some(identity()?),
                len,
            )?))
        })
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    let mut link = Link::new(events, Some(0))?;
    let report = probe(None, 10, 1024)?.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), NeighborStatus::Inconclusive);
    assert_eq!(report.summary().received_packets(), 4);
    Ok(())
}

#[test]
fn shared_probe_invariants_hold() -> Result<(), Box<dyn Error>> {
    crate::probe_invariants::verify(&crate::probe_invariants::ProbeSpec {
        run: &|limits, link, cancelled, deadline| {
            let p = ArpProbe::new(
                MacAddress::new(LOCAL_MAC)?,
                LOCAL_IP,
                TARGET_IP,
                None,
                limits,
            )?;
            Ok(match deadline {
                Some(d) => p.run_until(link, cancelled, d)?,
                None => p.run(link, cancelled)?,
            })
        },
        summary: ArpReport::summary,
        observations: |r| r.observations().len(),
        is_observed: |r| r.status() == NeighborStatus::Observed,
        is_inconclusive: |r| r.status() == NeighborStatus::Inconclusive,
        valid_frame: reply(REMOTE_MAC, TARGET_IP, LOCAL_IP),
        unrelated_frame: reply(REMOTE_MAC, Ipv4Addr::new(192, 0, 2, 99), LOCAL_IP),
    })
}
