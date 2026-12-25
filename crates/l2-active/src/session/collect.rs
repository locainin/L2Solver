//! Shared bounded observation collectors and deadline preparation

use std::{
    num::NonZeroU8,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_capture::CapturedFrame;

use crate::{ActiveLink, Limits, RunError, RunSummary};

use super::receive::run_listen_until;
use super::sequence::{run_burst_until, run_sequence_until, run_single_until};

pub const MAX_OBSERVATIONS: usize = 64;
/// Minimum deadline reserve kept after the final cleanup interval so mandatory restoration can send
pub const CLEANUP_SEND_RESERVE: Duration = Duration::from_millis(25);

pub struct BoundedCollection<T> {
    pub observations: Vec<T>,
    pub unmatched_packets: u32,
    pub summary: RunSummary,
}

pub enum CollectAction<T> {
    Retain(T),
    Ignore,
    Unmatched,
}

pub fn deadline_for(limits: Limits) -> Result<Instant, RunError> {
    Instant::now()
        .checked_add(limits.timeout())
        .ok_or(RunError::DeadlineOverflow)
}

pub fn collect_bounded<T>(
    link: &mut impl ActiveLink,
    limits: Limits,
    cancelled: &AtomicBool,
    deadline: Instant,
    mut accept: impl FnMut(CapturedFrame) -> Option<T>,
) -> Result<BoundedCollection<T>, RunError> {
    collect_bounded_with(link, limits, cancelled, deadline, |frame, _| {
        accept(frame).map_or(CollectAction::Unmatched, CollectAction::Retain)
    })
}

pub fn collect_bounded_with<T>(
    link: &mut impl ActiveLink,
    limits: Limits,
    cancelled: &AtomicBool,
    deadline: Instant,
    classify: impl FnMut(CapturedFrame, &[T]) -> CollectAction<T>,
) -> Result<BoundedCollection<T>, RunError> {
    collect_with(MAX_OBSERVATIONS, classify, |accept| {
        run_listen_until(link, limits, cancelled, deadline, accept)
    })
}

pub fn collect_single_until<T>(
    link: &mut impl ActiveLink,
    frame: &[u8],
    limits: Limits,
    cancelled: &AtomicBool,
    deadline: Instant,
    capacity: usize,
    classify: impl FnMut(CapturedFrame, &[T]) -> CollectAction<T>,
) -> Result<BoundedCollection<T>, RunError> {
    collect_with(capacity, classify, |accept| {
        run_single_until(link, frame, limits, cancelled, deadline, accept)
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "the shared burst collector keeps link, frame, budgets, cancellation, deadline, capacity, and classifier explicit"
)]
pub fn collect_burst_until<T>(
    link: &mut impl ActiveLink,
    frame: &[u8],
    repetitions: NonZeroU8,
    interval: Duration,
    limits: Limits,
    cancelled: &AtomicBool,
    deadline: Instant,
    capacity: usize,
    classify: impl FnMut(CapturedFrame, &[T]) -> CollectAction<T>,
) -> Result<BoundedCollection<T>, RunError> {
    collect_with(capacity, classify, |accept| {
        run_burst_until(
            link,
            frame,
            repetitions,
            interval,
            limits,
            cancelled,
            deadline,
            accept,
        )
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "the shared sequence collector keeps link, frames, interval, budgets, cancellation, deadline, capacity, and classifier explicit"
)]
pub fn collect_sequence_until<'a, T>(
    link: &mut impl ActiveLink,
    frames: impl ExactSizeIterator<Item = &'a [u8]>,
    interval: Duration,
    limits: Limits,
    cancelled: &AtomicBool,
    deadline: Instant,
    capacity: usize,
    classify: impl FnMut(CapturedFrame, &[T]) -> CollectAction<T>,
) -> Result<BoundedCollection<T>, RunError> {
    collect_with(capacity, classify, |accept| {
        run_sequence_until(link, frames, interval, limits, cancelled, deadline, accept)
    })
}

fn collect_with<T>(
    capacity: usize,
    mut classify: impl FnMut(CapturedFrame, &[T]) -> CollectAction<T>,
    run: impl FnOnce(&mut dyn FnMut(CapturedFrame) -> bool) -> Result<RunSummary, RunError>,
) -> Result<BoundedCollection<T>, RunError> {
    let mut observations = Vec::new();
    observations
        .try_reserve_exact(capacity)
        .map_err(|_| RunError::Allocation)?;
    let mut unmatched_packets = 0_u32;
    let mut accept = |frame: CapturedFrame| match classify(frame, &observations) {
        CollectAction::Retain(observation) => {
            observations.push(observation);
            observations.len() == capacity
        }
        CollectAction::Ignore => false,
        CollectAction::Unmatched => {
            unmatched_packets += 1;
            false
        }
    };
    let summary = run(&mut accept)?;
    Ok(BoundedCollection {
        observations,
        unmatched_packets,
        summary,
    })
}
