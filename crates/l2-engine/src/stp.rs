//! Passive STP root observation over decoded codec frames

use crate::clock::MonoTime;
use l2_capture::InterfaceId;
use l2_codecs::{BridgeId, StpFrame};
use std::{
    collections::{BTreeMap, HashMap},
    fmt,
    time::Duration,
};

/// Absolute ceiling for interface samples retained by one observer
pub const ABSOLUTE_MAX_STP_SAMPLES: usize = 4_096;

/// Result of one passive STP observation update
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StpUpdate {
    /// The observation did not change the currently visible root
    Unchanged,
    /// The latest visible root differs from the previous visible root
    RootChanged {
        /// Root before the update, if any sample was visible
        previous: Option<BridgeId>,
        /// Root after the update, if a sample is visible
        current: Option<BridgeId>,
    },
    /// The previous visible root disappeared because its sample aged out
    RootAged {
        /// Root that no longer has a live observation
        root: BridgeId,
    },
    /// A link-down event removed the sample that supplied the previous root
    InterfaceRemoved {
        /// Root before removing the interface sample
        previous: Option<BridgeId>,
        /// Root after removing the interface sample
        current: Option<BridgeId>,
    },
}

/// Errors from passive STP observation
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StpObserverError {
    /// The age interval must be representable and nonzero
    InvalidAge,
    /// An observation was supplied before the previous observation
    TimeWentBackwards {
        /// Last accepted observation instant
        previous: MonoTime,
        /// Rejected observation instant
        current: MonoTime,
    },
    /// The observer's monotonic sample-order counter is exhausted
    SampleSequenceExhausted,
    /// The observer has reached its configured interface-sample limit
    SampleLimitReached { limit: usize },
    /// A requested interface-sample capacity is outside the safe range
    InvalidSampleCapacity { capacity: usize, max: usize },
}

impl fmt::Display for StpObserverError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAge => {
                formatter.write_str("STP observation age must be nonzero and fit in nanoseconds")
            }
            Self::TimeWentBackwards { previous, current } => {
                write!(
                    formatter,
                    "STP observation time moved backwards from {previous} to {current}"
                )
            }
            Self::SampleSequenceExhausted => {
                formatter.write_str("STP observation sequence counter is exhausted")
            }
            Self::SampleLimitReached { limit } => {
                write!(
                    formatter,
                    "STP observer has reached its sample limit of {limit}"
                )
            }
            Self::InvalidSampleCapacity { capacity, max } => {
                write!(
                    formatter,
                    "STP sample capacity {capacity} is outside 1..={max}"
                )
            }
        }
    }
}

impl std::error::Error for StpObserverError {}

#[derive(Clone, Copy, Debug)]
struct Sample {
    order: u64,
    root: BridgeId,
}

#[derive(Clone, Copy, Debug)]
struct OrderedSample {
    seen_at: MonoTime,
    interface: InterfaceId,
    root: BridgeId,
}

/// Bounded passive STP/RSTP root tracker
///
/// The observer intentionally does not run a spanning-tree election. It keeps
/// the latest decoded root advertisement per capture interface and reports
/// changes or expiry in arrival order. This makes vendor behavior visible
/// without granting a protocol module active control
pub struct StpObserver {
    max_age_nanos: u64,
    max_samples: usize,
    samples: HashMap<InterfaceId, Sample>,
    // Arrival order matches monotonic seen_at, so expiry pops from the front
    // and the latest visible root is always the last entry
    by_order: BTreeMap<u64, OrderedSample>,
    current_root: Option<BridgeId>,
    last_time: Option<MonoTime>,
    next_order: u64,
    root_changes: u64,
}

impl StpObserver {
    /// Construct a passive observer with a checked sample lifetime
    ///
    /// # Errors
    /// Returns [`StpObserverError::InvalidAge`] for zero or unrepresentable
    /// durations
    pub fn new(max_age: Duration) -> Result<Self, StpObserverError> {
        Self::with_capacity(max_age, ABSOLUTE_MAX_STP_SAMPLES)
    }

    /// Construct a passive observer with checked age and sample limits
    ///
    /// # Errors
    /// Returns [`StpObserverError::InvalidAge`] for zero or unrepresentable
    /// durations, or [`StpObserverError::InvalidSampleCapacity`] for an
    /// invalid interface-sample capacity
    pub fn with_capacity(max_age: Duration, max_samples: usize) -> Result<Self, StpObserverError> {
        let max_age_nanos = u64::try_from(max_age.as_nanos())
            .ok()
            .filter(|nanos| *nanos > 0)
            .ok_or(StpObserverError::InvalidAge)?;
        if max_samples == 0 || max_samples > ABSOLUTE_MAX_STP_SAMPLES {
            return Err(StpObserverError::InvalidSampleCapacity {
                capacity: max_samples,
                max: ABSOLUTE_MAX_STP_SAMPLES,
            });
        }
        Ok(Self {
            max_age_nanos,
            max_samples,
            samples: HashMap::new(),
            by_order: BTreeMap::new(),
            current_root: None,
            last_time: None,
            next_order: 0,
            root_changes: 0,
        })
    }

    /// Return the configured lifetime used for passive samples
    #[must_use]
    pub const fn max_age(&self) -> Duration {
        Duration::from_nanos(self.max_age_nanos)
    }

    /// Return the currently visible root advertisement
    #[must_use]
    pub const fn current_root(&self) -> Option<BridgeId> {
        self.current_root
    }

    /// Return the number of interfaces with unexpired tree advertisements
    #[must_use]
    pub fn sample_count(&self) -> usize {
        self.samples.len()
    }

    /// Return the count of actual visible-root transitions
    #[must_use]
    pub const fn root_changes(&self) -> u64 {
        self.root_changes
    }

    /// Return the latest unexpired root seen on one capture interface
    #[must_use]
    pub fn interface_root(&self, interface: InterfaceId) -> Option<BridgeId> {
        self.samples.get(&interface).map(|sample| sample.root)
    }

    /// Observe one decoded STP/RSTP frame at a monotonic engine instant
    ///
    /// Topology-change notifications do not carry a root identifier and are
    /// retained by the codec caller without changing this root view
    ///
    /// # Errors
    /// Returns a time-ordering error without changing the observer
    pub fn observe(
        &mut self,
        at: MonoTime,
        interface: InterfaceId,
        frame: &StpFrame<'_>,
    ) -> Result<StpUpdate, StpObserverError> {
        self.validate_time(at)?;
        let previous = self.current_root;
        let cause = if let Some(root) = frame.root {
            // Check capacity before removing stale samples so a rejected update
            // cannot mutate observer state
            if !self.samples.contains_key(&interface) && !self.has_capacity_at(at) {
                return Err(StpObserverError::SampleLimitReached {
                    limit: self.max_samples,
                });
            }
            let order = self
                .next_order
                .checked_add(1)
                .ok_or(StpObserverError::SampleSequenceExhausted)?;
            self.expire_samples(at);
            if let Some(old) = self.samples.insert(interface, Sample { order, root }) {
                self.by_order.remove(&old.order);
            }
            self.by_order.insert(
                order,
                OrderedSample {
                    seen_at: at,
                    interface,
                    root,
                },
            );
            self.next_order = order;
            UpdateCause::Observation
        } else {
            // A topology-change notification carries no root sample, so any
            // root loss at this timestamp is due to expiry
            self.expire_samples(at);
            UpdateCause::Age
        };
        let current = self.select_latest_root();
        self.current_root = current;
        self.last_time = Some(at);
        Ok(self.root_update(previous, current, cause))
    }

    /// Expire observations at a monotonic instant
    ///
    /// A sample expires when its age reaches the configured maximum. The
    /// method keeps the last accepted time even when no sample expires
    ///
    /// # Errors
    /// Returns a time-ordering error without changing observer state
    pub fn expire(&mut self, at: MonoTime) -> Result<StpUpdate, StpObserverError> {
        self.validate_time(at)?;
        let previous = self.current_root;
        self.expire_samples(at);
        let current = self.select_latest_root();
        self.current_root = current;
        self.last_time = Some(at);
        Ok(self.root_update(previous, current, UpdateCause::Age))
    }

    /// Remove one interface's observation after a verified link-down event
    ///
    /// # Errors
    /// Returns a time-ordering error without changing observer state
    pub fn interface_down(
        &mut self,
        at: MonoTime,
        interface: InterfaceId,
    ) -> Result<StpUpdate, StpObserverError> {
        self.validate_time(at)?;
        let previous = self.current_root;
        self.expire_samples(at);
        let removed = if let Some(sample) = self.samples.remove(&interface) {
            self.by_order.remove(&sample.order);
            true
        } else {
            false
        };
        let current = self.select_latest_root();
        self.current_root = current;
        self.last_time = Some(at);
        // Only attribute root loss to interface removal when a live sample was removed
        let cause = if removed {
            UpdateCause::InterfaceDown
        } else {
            UpdateCause::Age
        };
        Ok(self.root_update(previous, current, cause))
    }

    fn validate_time(&self, at: MonoTime) -> Result<(), StpObserverError> {
        if let Some(previous) = self.last_time
            && at < previous
        {
            return Err(StpObserverError::TimeWentBackwards {
                previous,
                current: at,
            });
        }
        Ok(())
    }

    // Because samples are ordered by non-decreasing seen_at, at least one entry
    // will expire if and only if the oldest entry is expired at `at`
    fn has_capacity_at(&self, at: MonoTime) -> bool {
        if self.samples.len() < self.max_samples {
            return true;
        }
        self.by_order
            .first_key_value()
            .is_some_and(|(_, oldest)| self.is_expired(oldest.seen_at, at))
    }

    const fn is_expired(&self, seen_at: MonoTime, at: MonoTime) -> bool {
        at.nanos() - seen_at.nanos() >= self.max_age_nanos
    }

    fn expire_samples(&mut self, at: MonoTime) {
        let max_age_nanos = self.max_age_nanos;
        while let Some(entry) = self.by_order.first_entry() {
            if at.nanos() - entry.get().seen_at.nanos() < max_age_nanos {
                break;
            }
            let expired = entry.remove();
            self.samples.remove(&expired.interface);
        }
    }

    fn select_latest_root(&self) -> Option<BridgeId> {
        self.by_order
            .last_key_value()
            .map(|(_, sample)| sample.root)
    }

    fn root_update(
        &mut self,
        previous: Option<BridgeId>,
        current: Option<BridgeId>,
        cause: UpdateCause,
    ) -> StpUpdate {
        if previous == current {
            return StpUpdate::Unchanged;
        }
        self.root_changes = self.root_changes.saturating_add(1);
        if matches!(cause, UpdateCause::Age)
            && let (Some(root), None) = (previous, current)
        {
            return StpUpdate::RootAged { root };
        }
        if matches!(cause, UpdateCause::InterfaceDown) {
            return StpUpdate::InterfaceRemoved { previous, current };
        }
        StpUpdate::RootChanged { previous, current }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UpdateCause {
    Observation,
    Age,
    InterfaceDown,
}
