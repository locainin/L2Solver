//! Private correlation keys are discarded before serialization

use l2_capture::InterfaceId;
use l2_codecs::passive::NetworkAddress;
use l2_core::{MAX_VLAN_TAGS, VlanTag};
use serde::Serialize;
use std::collections::BTreeMap;

pub(super) const MAX_KEYS: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Scope {
    pub interface: InterfaceId,
    vlans: [u16; MAX_VLAN_TAGS],
    vlan_len: u8,
}

impl Scope {
    pub(super) fn new(interface: InterfaceId, tags: &[VlanTag]) -> Self {
        let mut vlans = [0; MAX_VLAN_TAGS];
        let mut vlan_len = 0_u8;
        for (slot, tag) in vlans.iter_mut().zip(tags) {
            *slot = tag.tci & 0xfff;
            vlan_len += 1;
        }
        Self {
            interface,
            vlans,
            vlan_len,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Key {
    V4(Scope, [u8; 4], [u8; 16]),
    V6(Scope, [u8; 3]),
    Advertisement(Scope, NetworkAddress, u16),
}

#[derive(Default, Serialize)]
pub(super) struct Correlations {
    timing: BTreeMap<&'static str, Intervals>,
    timing_limit: u64,
    #[serde(skip)]
    starts: BTreeMap<(&'static str, Key), Option<i128>>,
    #[serde(skip)]
    states: BTreeMap<(&'static str, Key), State>,
}

struct State {
    value: u8,
    awaiting_repeat: bool,
}

#[derive(Default, Serialize)]
pub(super) struct Intervals {
    samples: u64,
    missing: u64,
    regressing: u64,
    min_ns: Option<i128>,
    max_ns: Option<i128>,
    mean_ns: Option<i128>,
    range_ns: Option<i128>,
    #[serde(skip)]
    total_ns: Option<i128>,
}

impl Intervals {
    pub(super) fn add(&mut self, start: Option<i128>, end: Option<i128>) {
        let (Some(start), Some(end)) = (start, end) else {
            self.missing += 1;
            return;
        };
        let delta = end - start;
        if delta < 0 {
            self.regressing += 1;
            return;
        }
        // An extreme timestamp sum can overflow even though every delta fits
        self.total_ns = if self.samples == 0 {
            Some(delta)
        } else {
            self.total_ns.and_then(|total| total.checked_add(delta))
        };
        self.samples += 1;
        self.mean_ns = self.total_ns.map(|total| total / i128::from(self.samples));
        self.min_ns = Some(self.min_ns.map_or(delta, |old| old.min(delta)));
        self.max_ns = Some(self.max_ns.map_or(delta, |old| old.max(delta)));
        self.range_ns = self.max_ns.zip(self.min_ns).map(|(max, min)| max - min);
    }
}

impl Correlations {
    pub(super) fn start(&mut self, name: &'static str, key: Key, time: Option<i128>) {
        // A retransmission leaves the first observed transmission as the baseline
        if self.starts.len() < MAX_KEYS {
            self.starts.entry((name, key)).or_insert(time);
        } else if !self.starts.contains_key(&(name, key)) {
            self.timing_limit += 1;
        }
    }

    pub(super) fn finish(
        &mut self,
        pending: &'static str,
        name: &'static str,
        key: Key,
        time: Option<i128>,
    ) {
        if let Some(start) = self.starts.remove(&(pending, key)) {
            self.timing.entry(name).or_default().add(start, time);
        }
    }

    pub(super) fn advertisement(
        &mut self,
        name: &'static str,
        key: Key,
        state: Option<u8>,
        time: Option<i128>,
    ) -> bool {
        let pair = (name, key);
        if self.starts.len() >= MAX_KEYS && !self.starts.contains_key(&pair) {
            self.timing_limit += 1;
            return false;
        }
        let mut changed = false;
        let mut repeated = false;
        if let Some(value) = state {
            let previous = self.states.entry(pair).or_insert(State {
                value,
                awaiting_repeat: false,
            });
            changed = previous.value != value;
            // Count only the first repeat following a change, never steady-state traffic
            repeated = previous.awaiting_repeat && !changed;
            previous.value = value;
            previous.awaiting_repeat = changed;
        }
        if let Some(last) = self.starts.insert(pair, time) {
            self.timing.entry(name).or_default().add(last, time);
            // Bound a transition by the adjacent observations, without inferring convergence
            if changed || repeated {
                self.timing
                    .entry(if changed {
                        "hsrp_state_change"
                    } else {
                        "hsrp_state_repeated"
                    })
                    .or_default()
                    .add(last, time);
            }
        }
        changed
    }
}
