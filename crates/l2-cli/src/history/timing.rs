//! Private correlation keys are discarded before serialization

use l2_capture::InterfaceId;
use l2_codecs::passive::NetworkAddress;
use serde::Serialize;
use std::collections::BTreeMap;

const MAX_KEYS: usize = 4096;

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Scope {
    pub interface: InterfaceId,
    pub vlans: Vec<u16>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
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
}

#[derive(Default, Serialize)]
struct Intervals {
    samples: u64,
    missing: u64,
    regressing: u64,
    min_ns: Option<i128>,
    max_ns: Option<i128>,
}

impl Intervals {
    fn add(&mut self, start: Option<i128>, end: Option<i128>) {
        let (Some(start), Some(end)) = (start, end) else {
            self.missing += 1;
            return;
        };
        let delta = end - start;
        if delta < 0 {
            self.regressing += 1;
            return;
        }
        self.samples += 1;
        self.min_ns = Some(self.min_ns.map_or(delta, |old| old.min(delta)));
        self.max_ns = Some(self.max_ns.map_or(delta, |old| old.max(delta)));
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

    pub(super) fn advertisement(&mut self, name: &'static str, key: Key, time: Option<i128>) {
        let pair = (name, key);
        if let Some(last) = self.starts.get_mut(&pair) {
            self.timing.entry(name).or_default().add(*last, time);
            *last = time;
        } else {
            self.start(name, pair.1, time);
        }
    }
}
