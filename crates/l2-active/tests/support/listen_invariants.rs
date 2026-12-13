use std::{
    error::Error,
    io,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_active::{ActiveLink, Limits, ReceiveEvent, RunSummary, StopReason};
use l2_capture::Direction;

use crate::support::{Link, captured, captured_with_direction, identity};

pub trait ListenHarness {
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

    fn is_observed(report: &Self::Report) -> bool {
        Self::observations(report) > 0
    }

    fn is_inconclusive(report: &Self::Report) -> bool {
        Self::observations(report) == 0
    }

    fn sample_frame(&self, index: u8) -> Result<Vec<u8>, Box<dyn Error>>;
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

pub fn verify<H: ListenHarness>(harness: &H) -> Result<(), Box<dyn Error>> {
    verify_cancel_and_deadline(harness)?;
    verify_loss_and_lifecycle(harness)?;
    verify_transport_failure(harness)?;
    verify_provenance_and_limits(harness)?;
    verify_observation_cap(harness)?;
    Ok(())
}

fn verify_cancel_and_deadline<H: ListenHarness>(harness: &H) -> Result<(), Box<dyn Error>> {
    let limits = default_limits(8, 4_096)?;
    let frame = harness.sample_frame(0)?;
    let mut link = Link::new(vec![frame_event(frame.clone())?], Some(0))?;
    let cancelled = harness.run(limits, &mut link, &AtomicBool::new(true))?;
    assert!(H::is_inconclusive(&cancelled));
    assert_eq!(H::observations(&cancelled), 0);
    assert_eq!(H::summary(&cancelled).stop_reason(), StopReason::Cancelled);
    assert!(!H::summary(&cancelled).send_attempted());
    assert_eq!(H::summary(&cancelled).sent_packets(), 0);

    let mut expired_link = Link::new(vec![frame_event(frame)?], Some(0))?;
    let expired = harness.run_until(
        limits,
        &mut expired_link,
        &AtomicBool::new(false),
        Instant::now(),
    )?;
    assert!(H::is_inconclusive(&expired));
    assert_eq!(H::observations(&expired), 0);
    assert_eq!(H::summary(&expired).stop_reason(), StopReason::Deadline);
    assert!(!H::summary(&expired).send_attempted());
    assert!(link.sent.is_empty() && expired_link.sent.is_empty());
    Ok(())
}

fn verify_loss_and_lifecycle<H: ListenHarness>(harness: &H) -> Result<(), Box<dyn Error>> {
    let limits = default_limits(8, 4_096)?;
    for loss in [None, Some(0), Some(3)] {
        let mut link = Link::new(Vec::new(), loss)?;
        let report = harness.run(limits, &mut link, &AtomicBool::new(false))?;
        assert!(H::is_inconclusive(&report));
        assert_eq!(H::observations(&report), 0);
        assert_eq!(H::summary(&report).capture_loss(), loss);
        assert_eq!(H::summary(&report).sent_packets(), 0);
    }

    let frame = harness.sample_frame(0)?;
    let mut down = Link::new(
        vec![frame_event(frame.clone())?, ReceiveEvent::InterfaceDown],
        Some(3),
    )?;
    down.backlog = Some(true);
    let report = harness.run(limits, &mut down, &AtomicBool::new(false))?;
    assert!(H::is_observed(&report));
    assert_eq!(H::observations(&report), 1);
    assert_eq!(H::summary(&report).stop_reason(), StopReason::InterfaceDown);
    assert_eq!(H::summary(&report).capture_loss(), Some(3));
    assert_eq!(H::summary(&report).capture_backlog(), Some(true));
    assert_eq!(down.sent, [] as [Vec<u8>; 0]);

    let mut backend = Link::new(
        vec![frame_event(frame)?, ReceiveEvent::BackendTimedOut],
        Some(0),
    )?;
    let report = harness.run(limits, &mut backend, &AtomicBool::new(false))?;
    assert!(H::is_observed(&report));
    assert_eq!(H::observations(&report), 1);
    assert_eq!(
        H::summary(&report).stop_reason(),
        StopReason::BackendDeadline
    );
    assert_eq!(backend.sent, [] as [Vec<u8>; 0]);
    Ok(())
}

fn verify_transport_failure<H: ListenHarness>(harness: &H) -> Result<(), Box<dyn Error>> {
    let mut broken = Link::new(Vec::new(), Some(0))?;
    broken.receive_error = Some(io::ErrorKind::BrokenPipe);
    broken.loss_error = Some(io::ErrorKind::Unsupported);
    broken.backlog_error = Some(io::ErrorKind::PermissionDenied);
    let report = harness.run(
        default_limits(8, 4_096)?,
        &mut broken,
        &AtomicBool::new(false),
    )?;
    assert!(H::is_inconclusive(&report));
    assert_eq!(H::observations(&report), 0);
    assert_eq!(
        H::summary(&report).stop_reason(),
        StopReason::TransportError
    );
    assert_eq!(H::summary(&report).total_received_packets(), None);
    assert_eq!(H::summary(&report).total_received_bytes(), None);
    assert!(H::summary(&report).loss_error().is_some());
    assert!(H::summary(&report).backlog_error().is_some());
    assert_eq!(broken.sent, [] as [Vec<u8>; 0]);
    Ok(())
}

fn verify_provenance_and_limits<H: ListenHarness>(harness: &H) -> Result<(), Box<dyn Error>> {
    let frame = harness.sample_frame(0)?;
    let len = u32::try_from(frame.len())?;
    let truncated = captured(frame.clone(), Some(identity()?), len + 1)?;
    let unknown = captured(frame.clone(), None, len)?;
    let outbound =
        captured_with_direction(frame.clone(), Some(identity()?), len, Direction::Outbound)?;
    let mut prov_link = Link::new(
        vec![
            ReceiveEvent::Frame(truncated),
            ReceiveEvent::Frame(unknown),
            ReceiveEvent::Frame(outbound),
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
    assert_eq!(H::summary(&prov).unscoped_packets(), 1);
    assert_eq!(H::summary(&prov).outbound_packets(), 1);

    let frame_len = u64::try_from(frame.len())?;
    for (packets, bytes, expected) in [
        (1, 4_096, StopReason::PacketLimit),
        (4, frame_len, StopReason::ByteLimit),
    ] {
        let mut link = Link::new(
            vec![frame_event(frame.clone())?, frame_event(frame.clone())?],
            Some(0),
        )?;
        let report = harness.run(
            default_limits(packets, bytes)?,
            &mut link,
            &AtomicBool::new(false),
        )?;
        assert!(H::is_observed(&report));
        assert_eq!(H::observations(&report), 1);
        assert_eq!(H::summary(&report).received_packets(), 1);
        assert_eq!(H::summary(&report).stop_reason(), expected);
        assert!(!H::summary(&report).send_attempted());
    }
    Ok(())
}

fn verify_observation_cap<H: ListenHarness>(harness: &H) -> Result<(), Box<dyn Error>> {
    let events = (0_u8..65)
        .map(|index| frame_event(harness.sample_frame(index)?))
        .collect::<Result<Vec<_>, _>>()?;
    let mut link = Link::new(events, Some(0))?;
    let report = harness.run(
        default_limits(70, 100_000)?,
        &mut link,
        &AtomicBool::new(false),
    )?;
    assert_eq!(H::observations(&report), 64);
    assert_eq!(H::summary(&report).received_packets(), 64);
    assert_eq!(
        H::summary(&report).stop_reason(),
        StopReason::ObservationLimit
    );
    assert_eq!(link.sent, [] as [Vec<u8>; 0]);
    Ok(())
}
