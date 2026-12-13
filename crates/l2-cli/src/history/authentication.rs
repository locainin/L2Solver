//! Pair saved EAP exchanges using private link context and the final request ID

use super::timing::{Intervals, MAX_KEYS, Scope};
use l2_core::EthernetFrame;
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Link(Scope, [u8; 6], [u8; 6]);

struct Pending {
    start: Option<i128>,
    id: u8,
    answered: bool,
}

#[derive(Default, Serialize)]
pub(super) struct Statistics {
    success: u64,
    failure: u64,
    unmatched_result: u64,
    unmatched_response: u64,
    repeated_requests: u64,
    repeated_responses: u64,
    pending: usize,
    limit: u64,
    duration: Intervals,
    #[serde(skip)]
    links: BTreeMap<Link, Pending>,
}

impl Statistics {
    pub(super) fn observe(&mut self, scope: Scope, frame: &EthernetFrame<'_>, time: Option<i128>) {
        // The projected code already passed the EAPOL and inner EAP length checks
        let [_, 0, _, _, code, id, ..] = *frame.payload else {
            return;
        };
        let link = if code == 2 {
            Link(scope, frame.destination, frame.source)
        } else {
            Link(scope, frame.source, frame.destination)
        };
        match code {
            1 => self.request(link, id, time),
            2 => {
                if let Some(pending) = self.links.get_mut(&link).filter(|p| p.id == id) {
                    self.repeated_responses += u64::from(pending.answered);
                    pending.answered = true;
                } else {
                    self.unmatched_response += 1;
                }
            }
            3 | 4 => self.result(&link, id, code == 3, time),
            _ => return,
        }
        self.pending = self.links.len();
    }

    fn request(&mut self, link: Link, id: u8, time: Option<i128>) {
        if let Some(previous) = self.links.get_mut(&link) {
            if previous.id == id {
                self.repeated_requests += 1;
            } else {
                // A multi-round conversation retains its original starting timestamp
                previous.id = id;
                previous.answered = false;
            }
        } else if self.links.len() < MAX_KEYS {
            self.links.insert(
                link,
                Pending {
                    start: time,
                    id,
                    answered: false,
                },
            );
        } else {
            self.limit += 1;
        }
    }

    fn result(&mut self, link: &Link, id: u8, success: bool, time: Option<i128>) {
        // Out-of-order terminal messages cannot consume a different pending exchange
        if !self
            .links
            .get(link)
            .is_some_and(|p| p.id == id && p.answered)
        {
            self.unmatched_result += 1;
            return;
        }
        if let Some(pending) = self.links.remove(link) {
            self.success += u64::from(success);
            self.failure += u64::from(!success);
            self.duration.add(pending.start, time);
        }
    }
}
