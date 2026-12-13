use std::{
    error::Error,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_active::{ActiveLink, Limits, PreSendUsage, ReceiveEvent, RunSummary, StopReason};
use l2_capture::Direction;

use crate::support::{Link, captured, captured_with_direction, identity};

pub trait ProbeHarness {
    type Report;

    fn run(
        &self,
        limits: Limits,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<Self::Report, Box<dyn Error>>;

    fn run_until(
        &self,
        limits: Limits,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<Self::Report, Box<dyn Error>>;

    fn summary(report: &Self::Report) -> &RunSummary;
    fn observations(report: &Self::Report) -> usize;
    fn is_observed(report: &Self::Report) -> bool;
    fn is_inconclusive(report: &Self::Report) -> bool;
    fn valid_frame(&self) -> Vec<u8>;
    fn unrelated_frame(&self) -> Vec<u8>;
}

fn frame_event(bytes: Vec<u8>) -> Result<ReceiveEvent, Box<dyn Error>> {
    let len = u32::try_from(bytes.len())?;
    Ok(ReceiveEvent::Frame(captured(
        bytes,
        Some(identity()?),
        len,
    )?))
}

fn default_limits(packets: u32, bytes: u64) -> Result<Limits, Box<dyn Error>> {
    Ok(Limits::new(Duration::from_millis(20), packets, bytes)?)
}

pub fn verify<H: ProbeHarness>(harness: &H) -> Result<(), Box<dyn Error>> {
    verify_pre_send_stops(harness)?;
    verify_loss_and_lifecycle(harness)?;
    verify_provenance_and_limits(harness)?;
    Ok(())
}

fn verify_pre_send_stops<H: ProbeHarness>(harness: &H) -> Result<(), Box<dyn Error>> {
    let limits = default_limits(8, 4_096)?;
    let mut cancelled_link = Link::new(Vec::new(), Some(0))?;
    let cancelled = harness.run(limits, &mut cancelled_link, &AtomicBool::new(true))?;
    assert!(H::is_inconclusive(&cancelled));
    assert_eq!(H::summary(&cancelled).stop_reason(), StopReason::Cancelled);
    assert!(!H::summary(&cancelled).send_attempted());
    assert_eq!(H::summary(&cancelled).sent_packets(), 0);
    assert_eq!(cancelled_link.sent, [] as [Vec<u8>; 0]);

    let mut expired_link = Link::new(Vec::new(), Some(0))?;
    let expired = harness.run_until(
        limits,
        &mut expired_link,
        &AtomicBool::new(false),
        Instant::now(),
    )?;
    assert!(H::is_inconclusive(&expired));
    assert_eq!(H::summary(&expired).stop_reason(), StopReason::Deadline);
    assert!(!H::summary(&expired).send_attempted());
    assert_eq!(H::summary(&expired).sent_packets(), 0);
    assert_eq!(expired_link.sent, [] as [Vec<u8>; 0]);

    let mut cancel_send = Link::new(Vec::new(), None)?;
    cancel_send.cancel_during_send = true;
    let report = harness.run(limits, &mut cancel_send, &AtomicBool::new(false))?;
    assert_eq!(H::summary(&report).stop_reason(), StopReason::Cancelled);
    assert!(H::summary(&report).send_attempted());
    assert_eq!(H::summary(&report).sent_packets(), 0);
    assert_eq!(cancel_send.sent, [] as [Vec<u8>; 0]);

    let mut timeout_send = Link::new(Vec::new(), None)?;
    timeout_send.timeout_during_send = true;
    let report = harness.run(limits, &mut timeout_send, &AtomicBool::new(false))?;
    assert_eq!(H::summary(&report).stop_reason(), StopReason::Deadline);
    assert!(H::summary(&report).send_attempted());
    assert_eq!(H::summary(&report).sent_packets(), 0);
    Ok(())
}

fn verify_loss_and_lifecycle<H: ProbeHarness>(harness: &H) -> Result<(), Box<dyn Error>> {
    let limits = default_limits(8, 4_096)?;
    for loss in [None, Some(0), Some(3)] {
        let mut link = Link::new(Vec::new(), loss)?;
        let report = harness.run(limits, &mut link, &AtomicBool::new(false))?;
        assert!(H::is_inconclusive(&report));
        assert_eq!(H::summary(&report).capture_loss(), loss);
    }

    let valid = harness.valid_frame();
    let mut lossy = Link::new(vec![frame_event(valid.clone())?], Some(4))?;
    let report = harness.run(limits, &mut lossy, &AtomicBool::new(false))?;
    assert!(H::is_observed(&report));
    assert_eq!(H::observations(&report), 1);
    assert_eq!(H::summary(&report).capture_loss(), Some(4));

    let mut down = Link::new(
        vec![frame_event(valid.clone())?, ReceiveEvent::InterfaceDown],
        None,
    )?;
    let report = harness.run(limits, &mut down, &AtomicBool::new(false))?;
    assert!(H::is_observed(&report));
    assert_eq!(H::summary(&report).stop_reason(), StopReason::InterfaceDown);
    assert_eq!(H::observations(&report), 1);

    let mut backend = Link::new(
        vec![frame_event(valid)?, ReceiveEvent::BackendTimedOut],
        Some(0),
    )?;
    let report = harness.run(limits, &mut backend, &AtomicBool::new(false))?;
    assert!(H::is_observed(&report));
    assert_eq!(
        H::summary(&report).stop_reason(),
        StopReason::BackendDeadline
    );
    assert_eq!(H::summary(&report).total_received_packets(), None);
    assert_eq!(H::summary(&report).total_received_bytes(), None);
    Ok(())
}

fn verify_provenance_and_limits<H: ProbeHarness>(harness: &H) -> Result<(), Box<dyn Error>> {
    let valid = harness.valid_frame();
    let len = u32::try_from(valid.len())?;
    let truncated = captured(valid.clone(), Some(identity()?), len + 1)?;
    let unknown = captured(valid.clone(), None, len)?;
    let outbound =
        captured_with_direction(valid.clone(), Some(identity()?), len, Direction::Outbound)?;
    let unknown_dir =
        captured_with_direction(valid.clone(), Some(identity()?), len, Direction::Unknown)?;
    let mut prov_link = Link::new(
        vec![
            ReceiveEvent::Frame(truncated),
            ReceiveEvent::Frame(unknown),
            ReceiveEvent::Frame(outbound),
            ReceiveEvent::Frame(unknown_dir),
        ],
        Some(0),
    )?;
    let prov = harness.run(
        default_limits(8, 4_096)?,
        &mut prov_link,
        &AtomicBool::new(false),
    )?;
    assert!(H::is_inconclusive(&prov));
    assert_eq!(H::observations(&prov), 0);
    assert_eq!(H::summary(&prov).truncated_packets(), 1);
    assert_eq!(H::summary(&prov).unscoped_packets(), 2);
    assert_eq!(H::summary(&prov).outbound_packets(), 1);

    let unrelated = harness.unrelated_frame();
    let unrelated_len = u64::try_from(unrelated.len())?;
    for (packets, bytes, expected) in [
        (1, 4_096, StopReason::PacketLimit),
        (8, unrelated_len, StopReason::ByteLimit),
    ] {
        let mut link = Link::new(
            vec![frame_event(unrelated.clone())?, frame_event(valid.clone())?],
            Some(0),
        )?;
        let report = harness.run(
            default_limits(packets, bytes)?,
            &mut link,
            &AtomicBool::new(false),
        )?;
        assert!(H::is_inconclusive(&report));
        assert_eq!(H::summary(&report).received_packets(), 1);
        assert_eq!(H::summary(&report).stop_reason(), expected);
    }

    let mut drain = Link::new(vec![frame_event(unrelated)?, frame_event(valid)?], Some(0))?;
    drain.pre_send = Some(PreSendUsage::new(1, 60));
    let report = harness.run(
        default_limits(2, 4_096)?,
        &mut drain,
        &AtomicBool::new(false),
    )?;
    assert!(H::is_inconclusive(&report));
    assert_eq!(H::summary(&report).stop_reason(), StopReason::PacketLimit);
    assert_eq!(H::summary(&report).received_packets(), 1);
    assert_eq!(
        H::summary(&report).pre_send_usage(),
        Some(PreSendUsage::new(1, 60))
    );
    assert_eq!(H::summary(&report).total_received_packets(), Some(2));
    Ok(())
}
