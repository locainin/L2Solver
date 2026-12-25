//! Time-ordered timer storage

use crate::{MonoTime, TimerId};
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

#[derive(Debug)]
pub struct TimerQueue {
    by_time: BTreeMap<MonoTime, BTreeSet<TimerId>>,
    deadlines: BTreeMap<TimerId, MonoTime>,
    length: usize,
}

impl TimerQueue {
    pub(super) const fn new() -> Self {
        Self {
            by_time: BTreeMap::new(),
            deadlines: BTreeMap::new(),
            length: 0,
        }
    }

    pub(super) const fn len(&self) -> usize {
        self.length
    }

    pub(super) fn first_time(&self) -> Option<MonoTime> {
        self.by_time.keys().next().copied()
    }

    pub(super) fn insert(&mut self, deadline: MonoTime, timer: TimerId) {
        self.by_time.entry(deadline).or_default().insert(timer);
        self.deadlines.insert(timer, deadline);
        self.length += 1;
    }

    pub(super) fn cancel(&mut self, timer: TimerId) -> bool {
        let Some(deadline) = self.deadlines.remove(&timer) else {
            return false;
        };
        self.remove_from_bucket(deadline, timer)
    }

    pub(super) fn pop_at(&mut self, deadline: MonoTime) -> Option<TimerId> {
        let Entry::Occupied(mut entry) = self.by_time.entry(deadline) else {
            return None;
        };
        let timer = entry.get_mut().pop_first()?;
        if entry.get().is_empty() {
            entry.remove();
        }
        self.deadlines.remove(&timer);
        self.length -= 1;
        Some(timer)
    }

    pub(super) fn clear(&mut self) {
        self.by_time.clear();
        self.deadlines.clear();
        self.length = 0;
    }

    fn remove_from_bucket(&mut self, deadline: MonoTime, timer: TimerId) -> bool {
        let Entry::Occupied(mut entry) = self.by_time.entry(deadline) else {
            return false;
        };
        if !entry.get_mut().remove(&timer) {
            return false;
        }
        if entry.get().is_empty() {
            entry.remove();
        }
        self.length -= 1;
        true
    }
}
