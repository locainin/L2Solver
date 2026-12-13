use std::{error::Error, sync::atomic::AtomicBool, time::Instant};

use l2_active::{
    ActiveLink, Limits, RunSummary,
    switching::{
        dtp::{DtpEvidence, DtpMalformed, DtpMonitor, DtpObservation, DtpReport},
        vtp::{VtpMonitor, VtpReport},
    },
};

use crate::{fixture, listen_invariants::ListenHarness, support::Link};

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

struct DtpHarness;
impl ListenHarness for DtpHarness {
    type Report = DtpReport;
    fn run(
        &self,
        limits: Limits,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<Self::Report, Box<dyn Error>> {
        Ok(DtpMonitor::new(limits).run(link, cancelled)?)
    }
    fn run_until(
        &self,
        limits: Limits,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<Self::Report, Box<dyn Error>> {
        Ok(DtpMonitor::new(limits).run_until(link, cancelled, deadline)?)
    }
    fn summary(report: &Self::Report) -> &RunSummary {
        report.summary()
    }
    fn observations(report: &Self::Report) -> usize {
        report.observations().len()
    }
    fn sample_frame(&self, _index: u8) -> Result<Vec<u8>, Box<dyn Error>> {
        Ok(fixture::DTP.to_vec())
    }
}

struct VtpHarness;
impl ListenHarness for VtpHarness {
    type Report = VtpReport;
    fn run(
        &self,
        limits: Limits,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<Self::Report, Box<dyn Error>> {
        Ok(VtpMonitor::new(limits).run(link, cancelled)?)
    }
    fn run_until(
        &self,
        limits: Limits,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<Self::Report, Box<dyn Error>> {
        Ok(VtpMonitor::new(limits).run_until(link, cancelled, deadline)?)
    }
    fn summary(report: &Self::Report) -> &RunSummary {
        report.summary()
    }
    fn observations(report: &Self::Report) -> usize {
        report.observations().len()
    }
    fn sample_frame(&self, _index: u8) -> Result<Vec<u8>, Box<dyn Error>> {
        Ok(fixture::SUMMARY.to_vec())
    }
}

#[test]
fn dtp_and_vtp_shared_listen_invariants_hold() -> Result<(), Box<dyn Error>> {
    crate::listen_invariants::verify(&DtpHarness)?;
    crate::listen_invariants::verify(&VtpHarness)
}
