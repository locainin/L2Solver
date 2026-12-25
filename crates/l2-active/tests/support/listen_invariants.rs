use std::{
    error::Error,
    io,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_active::{Limits, ReceiveEvent, RunSummary, StopReason};
use l2_capture::Direction;

use crate::support::{Link, captured, captured_with_direction, identity};

pub type RunListenFn<'a, R> =
    &'a dyn Fn(Limits, &mut Link, &AtomicBool, Option<Instant>) -> Result<R, Box<dyn Error>>;

pub struct ListenSpec<'a, R> {
    pub run: RunListenFn<'a, R>,
    pub summary: fn(&R) -> &RunSummary,
    pub observations: fn(&R) -> usize,
    pub is_observed: Option<fn(&R) -> bool>,
    pub is_inconclusive: Option<fn(&R) -> bool>,
    pub sample_frame: &'a dyn Fn(u8) -> Result<Vec<u8>, Box<dyn Error>>,
}

impl<R> ListenSpec<'_, R> {
    fn observed(&self, report: &R) -> bool {
        self.is_observed
            .map_or_else(|| (self.observations)(report) > 0, |check| check(report))
    }

    fn inconclusive(&self, report: &R) -> bool {
        self.is_inconclusive
            .map_or_else(|| (self.observations)(report) == 0, |check| check(report))
    }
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

pub fn verify<R>(spec: &ListenSpec<'_, R>) -> Result<(), Box<dyn Error>> {
    verify_cancel_and_deadline(spec)?;
    verify_loss_and_lifecycle(spec)?;
    verify_transport_failure(spec)?;
    verify_provenance_and_limits(spec)?;
    verify_observation_cap(spec)?;
    Ok(())
}

fn verify_cancel_and_deadline<R>(spec: &ListenSpec<'_, R>) -> Result<(), Box<dyn Error>> {
    let limits = default_limits(8, 4_096)?;
    let frame = (spec.sample_frame)(0)?;
    let mut link = Link::new(vec![frame_event(frame.clone())?], Some(0))?;
    let cancelled = (spec.run)(limits, &mut link, &AtomicBool::new(true), None)?;
    assert!(spec.inconclusive(&cancelled));
    assert_eq!((spec.observations)(&cancelled), 0);
    assert_eq!(
        (spec.summary)(&cancelled).stop_reason(),
        StopReason::Cancelled
    );
    assert!(!(spec.summary)(&cancelled).send_attempted());
    assert_eq!((spec.summary)(&cancelled).sent_packets(), 0);

    let mut expired_link = Link::new(vec![frame_event(frame)?], Some(0))?;
    let expired = (spec.run)(
        limits,
        &mut expired_link,
        &AtomicBool::new(false),
        Some(Instant::now()),
    )?;
    assert!(spec.inconclusive(&expired));
    assert_eq!((spec.observations)(&expired), 0);
    assert_eq!((spec.summary)(&expired).stop_reason(), StopReason::Deadline);
    assert!(!(spec.summary)(&expired).send_attempted());
    assert!(link.sent.is_empty() && expired_link.sent.is_empty());
    Ok(())
}

fn verify_loss_and_lifecycle<R>(spec: &ListenSpec<'_, R>) -> Result<(), Box<dyn Error>> {
    let limits = default_limits(8, 4_096)?;
    for loss in [None, Some(0), Some(3)] {
        let mut link = Link::new(Vec::new(), loss)?;
        let report = (spec.run)(limits, &mut link, &AtomicBool::new(false), None)?;
        assert!(spec.inconclusive(&report));
        assert_eq!((spec.observations)(&report), 0);
        assert_eq!((spec.summary)(&report).capture_loss(), loss);
        assert_eq!((spec.summary)(&report).sent_packets(), 0);
    }

    let frame = (spec.sample_frame)(0)?;
    let mut down = Link::new(
        vec![frame_event(frame.clone())?, ReceiveEvent::InterfaceDown],
        Some(3),
    )?;
    down.backlog = Some(true);
    let report = (spec.run)(limits, &mut down, &AtomicBool::new(false), None)?;
    assert!(spec.observed(&report));
    assert_eq!((spec.observations)(&report), 1);
    assert_eq!(
        (spec.summary)(&report).stop_reason(),
        StopReason::InterfaceDown
    );
    assert_eq!((spec.summary)(&report).capture_loss(), Some(3));
    assert_eq!((spec.summary)(&report).capture_backlog(), Some(true));
    assert_eq!(down.sent, [] as [Vec<u8>; 0]);

    let mut backend = Link::new(
        vec![frame_event(frame)?, ReceiveEvent::BackendTimedOut],
        Some(0),
    )?;
    let report = (spec.run)(limits, &mut backend, &AtomicBool::new(false), None)?;
    assert!(spec.observed(&report));
    assert_eq!((spec.observations)(&report), 1);
    assert_eq!(
        (spec.summary)(&report).stop_reason(),
        StopReason::BackendDeadline
    );
    assert_eq!(backend.sent, [] as [Vec<u8>; 0]);
    Ok(())
}

fn verify_transport_failure<R>(spec: &ListenSpec<'_, R>) -> Result<(), Box<dyn Error>> {
    let mut broken = Link::new(Vec::new(), Some(0))?;
    broken.receive_error = Some(io::ErrorKind::BrokenPipe);
    broken.loss_error = Some(io::ErrorKind::Unsupported);
    broken.backlog_error = Some(io::ErrorKind::PermissionDenied);
    let report = (spec.run)(
        default_limits(8, 4_096)?,
        &mut broken,
        &AtomicBool::new(false),
        None,
    )?;
    assert!(spec.inconclusive(&report));
    assert_eq!((spec.observations)(&report), 0);
    assert_eq!(
        (spec.summary)(&report).stop_reason(),
        StopReason::TransportError
    );
    assert_eq!((spec.summary)(&report).total_received_packets(), None);
    assert_eq!((spec.summary)(&report).total_received_bytes(), None);
    assert!((spec.summary)(&report).loss_error().is_some());
    assert!((spec.summary)(&report).backlog_error().is_some());
    assert_eq!(broken.sent, [] as [Vec<u8>; 0]);
    Ok(())
}

fn verify_provenance_and_limits<R>(spec: &ListenSpec<'_, R>) -> Result<(), Box<dyn Error>> {
    let frame = (spec.sample_frame)(0)?;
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
    let prov = (spec.run)(
        default_limits(8, 4_096)?,
        &mut prov_link,
        &AtomicBool::new(false),
        None,
    )?;
    assert!(spec.inconclusive(&prov));
    assert_eq!((spec.observations)(&prov), 0);
    assert_eq!((spec.summary)(&prov).truncated_packets(), 1);
    assert_eq!((spec.summary)(&prov).unscoped_packets(), 1);
    assert_eq!((spec.summary)(&prov).outbound_packets(), 1);

    let frame_len = u64::try_from(frame.len())?;
    for (packets, bytes, expected) in [
        (1, 4_096, StopReason::PacketLimit),
        (4, frame_len, StopReason::ByteLimit),
    ] {
        let mut link = Link::new(
            vec![frame_event(frame.clone())?, frame_event(frame.clone())?],
            Some(0),
        )?;
        let report = (spec.run)(
            default_limits(packets, bytes)?,
            &mut link,
            &AtomicBool::new(false),
            None,
        )?;
        assert!(spec.observed(&report));
        assert_eq!((spec.observations)(&report), 1);
        assert_eq!((spec.summary)(&report).received_packets(), 1);
        assert_eq!((spec.summary)(&report).stop_reason(), expected);
        assert!(!(spec.summary)(&report).send_attempted());
    }
    Ok(())
}

fn verify_observation_cap<R>(spec: &ListenSpec<'_, R>) -> Result<(), Box<dyn Error>> {
    let events = (0_u8..65)
        .map(|index| frame_event((spec.sample_frame)(index)?))
        .collect::<Result<Vec<_>, _>>()?;
    let mut link = Link::new(events, Some(0))?;
    let report = (spec.run)(
        default_limits(70, 100_000)?,
        &mut link,
        &AtomicBool::new(false),
        None,
    )?;
    assert_eq!((spec.observations)(&report), 64);
    assert_eq!((spec.summary)(&report).received_packets(), 64);
    assert_eq!(
        (spec.summary)(&report).stop_reason(),
        StopReason::ObservationLimit
    );
    assert_eq!(link.sent, [] as [Vec<u8>; 0]);
    Ok(())
}
