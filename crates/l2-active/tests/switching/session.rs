use std::{error::Error, sync::atomic::AtomicBool};

use l2_active::switching::{
    dtp::{DtpEvidence, DtpMalformed, DtpMonitor, DtpObservation, DtpReport},
    vtp::{VtpMonitor, VtpReport},
};

use super::fixture;
use crate::support::Link;

#[test]
fn filters_scope_for_wrong_destination_and_pid() -> Result<(), Box<dyn Error>> {
    let wrong_destination = fixture::change(fixture::DTP, 5, 0xcd)?;
    let wrong_pid = fixture::change(fixture::DTP, 21, 3)?;
    let mut link = Link::new(
        vec![
            fixture::event(&wrong_destination)?,
            fixture::event(&wrong_pid)?,
            fixture::event(fixture::DTP)?,
        ],
        Some(0),
    )?;
    let report =
        DtpMonitor::new(fixture::limits(5, 4096)?).run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.unmatched_packets(), 2);
    assert_eq!(report.observations().len(), 1);
    assert_eq!(link.sent, [] as [Vec<u8>; 0]);
    Ok(())
}

#[test]
fn tagged_and_non_cisco_snap_frames_are_outside_the_selected_profile() -> Result<(), Box<dyn Error>>
{
    let mut tagged = fixture::DTP
        .get(..12)
        .ok_or("missing Ethernet addresses")?
        .to_vec();
    tagged.extend_from_slice(&[0x81, 0x00, 0x00, 0x25]);
    tagged.extend_from_slice(fixture::DTP.get(12..).ok_or("missing Ethernet payload")?);
    let other_oui = fixture::change(fixture::DTP, 19, 1)?;
    let mut link = Link::new(
        vec![fixture::event(&tagged)?, fixture::event(&other_oui)?],
        Some(0),
    )?;
    let report =
        DtpMonitor::new(fixture::limits(8, 4096)?).run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.unmatched_packets(), 2);
    assert!(report.observations().is_empty());
    Ok(())
}

#[test]
fn malformed_envelopes_require_the_selected_destination_length_and_snap()
-> Result<(), Box<dyn Error>> {
    let mut malformed = fixture::DTP.to_vec();
    malformed
        .get_mut(12..14)
        .ok_or("missing declared length")?
        .copy_from_slice(&1500_u16.to_be_bytes());
    let wrong_destination = fixture::change(&malformed, 5, 0xcd)?;
    let mut reserved_length = malformed.clone();
    reserved_length
        .get_mut(12..14)
        .ok_or("missing declared length")?
        .copy_from_slice(&1501_u16.to_be_bytes());
    let wrong_protocol = fixture::change(&malformed, 21, 5)?;
    let events = [
        &malformed,
        &wrong_destination,
        &reserved_length,
        &wrong_protocol,
    ]
    .into_iter()
    .map(|frame| fixture::event(frame))
    .collect::<Result<Vec<_>, _>>()?;
    let mut link = Link::new(events, Some(0))?;
    let report =
        DtpMonitor::new(fixture::limits(8, 4096)?).run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.unmatched_packets(), 3);
    assert_eq!(report.observations().len(), 1);
    assert!(matches!(
        report.observations().first().map(DtpObservation::evidence),
        Some(DtpEvidence::Malformed(DtpMalformed::Ethernet))
    ));
    Ok(())
}

#[test]
fn dtp_and_vtp_shared_listen_invariants_hold() -> Result<(), Box<dyn Error>> {
    crate::listen_invariants::verify(&crate::listen_invariants::ListenSpec {
        run: &|limits, link, cancelled, deadline| {
            let m = DtpMonitor::new(limits);
            Ok(match deadline {
                Some(d) => m.run_until(link, cancelled, d)?,
                None => m.run(link, cancelled)?,
            })
        },
        summary: DtpReport::summary,
        observations: |r| r.observations().len(),
        is_observed: None,
        is_inconclusive: None,
        sample_frame: &|_| Ok(fixture::DTP.to_vec()),
    })?;
    crate::listen_invariants::verify(&crate::listen_invariants::ListenSpec {
        run: &|limits, link, cancelled, deadline| {
            let m = VtpMonitor::new(limits);
            Ok(match deadline {
                Some(d) => m.run_until(link, cancelled, d)?,
                None => m.run(link, cancelled)?,
            })
        },
        summary: VtpReport::summary,
        observations: |r| r.observations().len(),
        is_observed: None,
        is_inconclusive: None,
        sample_frame: &|_| Ok(fixture::SUMMARY.to_vec()),
    })
}
