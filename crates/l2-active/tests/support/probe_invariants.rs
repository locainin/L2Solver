use std::{
    error::Error,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_active::{Limits, PreSendUsage, ReceiveEvent, RunSummary, StopReason};
use l2_capture::Direction;

use crate::support::{Link, captured, captured_with_direction, identity};

pub type RunProbeFn<'a, R> =
    &'a dyn Fn(Limits, &mut Link, &AtomicBool, Option<Instant>) -> Result<R, Box<dyn Error>>;

pub struct ProbeSpec<'a, R> {
    pub run: RunProbeFn<'a, R>,
    pub summary: fn(&R) -> &RunSummary,
    pub observations: fn(&R) -> usize,
    pub is_observed: fn(&R) -> bool,
    pub is_inconclusive: fn(&R) -> bool,
    pub valid_frame: Vec<u8>,
    pub unrelated_frame: Vec<u8>,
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

pub fn verify<R>(spec: &ProbeSpec<'_, R>) -> Result<(), Box<dyn Error>> {
    verify_pre_send_stops(spec)?;
    verify_loss_and_lifecycle(spec)?;
    verify_provenance_and_limits(spec)?;
    Ok(())
}

fn verify_pre_send_stops<R>(spec: &ProbeSpec<'_, R>) -> Result<(), Box<dyn Error>> {
    let limits = default_limits(8, 4_096)?;
    let mut cancelled_link = Link::new(Vec::new(), Some(0))?;
    let cancelled = (spec.run)(limits, &mut cancelled_link, &AtomicBool::new(true), None)?;
    assert!((spec.is_inconclusive)(&cancelled));
    assert_eq!(
        (spec.summary)(&cancelled).stop_reason(),
        StopReason::Cancelled
    );
    assert!(!(spec.summary)(&cancelled).send_attempted());
    assert_eq!((spec.summary)(&cancelled).sent_packets(), 0);
    assert_eq!(cancelled_link.sent, [] as [Vec<u8>; 0]);

    let mut expired_link = Link::new(Vec::new(), Some(0))?;
    let expired = (spec.run)(
        limits,
        &mut expired_link,
        &AtomicBool::new(false),
        Some(Instant::now()),
    )?;
    assert!((spec.is_inconclusive)(&expired));
    assert_eq!((spec.summary)(&expired).stop_reason(), StopReason::Deadline);
    assert!(!(spec.summary)(&expired).send_attempted());
    assert_eq!((spec.summary)(&expired).sent_packets(), 0);
    assert_eq!(expired_link.sent, [] as [Vec<u8>; 0]);

    let mut cancel_send = Link::new(Vec::new(), None)?;
    cancel_send.cancel_during_send = true;
    let report = (spec.run)(limits, &mut cancel_send, &AtomicBool::new(false), None)?;
    assert_eq!((spec.summary)(&report).stop_reason(), StopReason::Cancelled);
    assert!((spec.summary)(&report).send_attempted());
    assert_eq!((spec.summary)(&report).sent_packets(), 0);
    assert_eq!(cancel_send.sent, [] as [Vec<u8>; 0]);

    let mut timeout_send = Link::new(Vec::new(), None)?;
    timeout_send.timeout_during_send = true;
    let report = (spec.run)(limits, &mut timeout_send, &AtomicBool::new(false), None)?;
    assert_eq!((spec.summary)(&report).stop_reason(), StopReason::Deadline);
    assert!((spec.summary)(&report).send_attempted());
    assert_eq!((spec.summary)(&report).sent_packets(), 0);
    Ok(())
}

fn verify_loss_and_lifecycle<R>(spec: &ProbeSpec<'_, R>) -> Result<(), Box<dyn Error>> {
    let limits = default_limits(8, 4_096)?;
    for loss in [None, Some(0), Some(3)] {
        let mut link = Link::new(Vec::new(), loss)?;
        let report = (spec.run)(limits, &mut link, &AtomicBool::new(false), None)?;
        assert!((spec.is_inconclusive)(&report));
        assert_eq!((spec.summary)(&report).capture_loss(), loss);
    }

    let valid = &spec.valid_frame;
    let mut lossy = Link::new(vec![frame_event(valid.clone())?], Some(4))?;
    let report = (spec.run)(limits, &mut lossy, &AtomicBool::new(false), None)?;
    assert!((spec.is_observed)(&report));
    assert_eq!((spec.observations)(&report), 1);
    assert_eq!((spec.summary)(&report).capture_loss(), Some(4));

    let mut down = Link::new(
        vec![frame_event(valid.clone())?, ReceiveEvent::InterfaceDown],
        None,
    )?;
    let report = (spec.run)(limits, &mut down, &AtomicBool::new(false), None)?;
    assert!((spec.is_observed)(&report));
    assert_eq!(
        (spec.summary)(&report).stop_reason(),
        StopReason::InterfaceDown
    );
    assert_eq!((spec.observations)(&report), 1);

    let mut backend = Link::new(
        vec![frame_event(valid.clone())?, ReceiveEvent::BackendTimedOut],
        Some(0),
    )?;
    let report = (spec.run)(limits, &mut backend, &AtomicBool::new(false), None)?;
    assert!((spec.is_observed)(&report));
    assert_eq!(
        (spec.summary)(&report).stop_reason(),
        StopReason::BackendDeadline
    );
    assert_eq!((spec.summary)(&report).total_received_packets(), None);
    assert_eq!((spec.summary)(&report).total_received_bytes(), None);
    Ok(())
}

fn verify_provenance_and_limits<R>(spec: &ProbeSpec<'_, R>) -> Result<(), Box<dyn Error>> {
    let valid = &spec.valid_frame;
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
    let prov = (spec.run)(
        default_limits(8, 4_096)?,
        &mut prov_link,
        &AtomicBool::new(false),
        None,
    )?;
    assert!((spec.is_inconclusive)(&prov));
    assert_eq!((spec.observations)(&prov), 0);
    assert_eq!((spec.summary)(&prov).truncated_packets(), 1);
    assert_eq!((spec.summary)(&prov).unscoped_packets(), 2);
    assert_eq!((spec.summary)(&prov).outbound_packets(), 1);

    let unrelated = &spec.unrelated_frame;
    let unrelated_len = u64::try_from(unrelated.len())?;
    for (packets, bytes, expected) in [
        (1, 4_096, StopReason::PacketLimit),
        (8, unrelated_len, StopReason::ByteLimit),
    ] {
        let mut link = Link::new(
            vec![frame_event(unrelated.clone())?, frame_event(valid.clone())?],
            Some(0),
        )?;
        let report = (spec.run)(
            default_limits(packets, bytes)?,
            &mut link,
            &AtomicBool::new(false),
            None,
        )?;
        assert!((spec.is_inconclusive)(&report));
        assert_eq!((spec.summary)(&report).received_packets(), 1);
        assert_eq!((spec.summary)(&report).stop_reason(), expected);
    }

    let mut drain = Link::new(
        vec![frame_event(unrelated.clone())?, frame_event(valid.clone())?],
        Some(0),
    )?;
    drain.pre_send = Some(PreSendUsage::new(1, 60));
    let report = (spec.run)(
        default_limits(2, 4_096)?,
        &mut drain,
        &AtomicBool::new(false),
        None,
    )?;
    assert!((spec.is_inconclusive)(&report));
    assert_eq!(
        (spec.summary)(&report).stop_reason(),
        StopReason::PacketLimit
    );
    assert_eq!((spec.summary)(&report).received_packets(), 1);
    assert_eq!(
        (spec.summary)(&report).pre_send_usage(),
        Some(PreSendUsage::new(1, 60))
    );
    assert_eq!((spec.summary)(&report).total_received_packets(), Some(2));
    Ok(())
}
