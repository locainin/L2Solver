//! Bounded DNS correlation state and tracking structures

use super::model::{DnsAddressUse, DnsObservation, DnsResponseMatch};
use crate::ForensicScope;
use l2_discovery::{NetworkAddress, dns::DnsDecoding};
use std::collections::BTreeMap;

#[derive(Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct QueryKey {
    pub(super) scope: ForensicScope,
    pub(super) client: NetworkAddress,
    pub(super) server: NetworkAddress,
    pub(super) client_port: u16,
    pub(super) server_port: u16,
    pub(super) id: u16,
    pub(super) questions: Vec<(Vec<u8>, u16, u16)>,
}

pub(super) struct DnsPlan {
    pub(super) key: QueryKey,
    pub(super) response: bool,
    pub(super) addresses: Vec<(usize, NetworkAddress)>,
}

pub(super) struct PendingAddress {
    pub(super) query: u64,
    pub(super) response: u64,
    pub(super) record: usize,
    pub(super) requester: NetworkAddress,
    // These two bits bound followups to the first observation in each client category
    pub(super) same_seen: bool,
    pub(super) other_seen: bool,
}

pub struct DnsTracker {
    pub(in crate::forensics) observations: Vec<DnsObservation>,
    pub(in crate::forensics) matches: Vec<DnsResponseMatch>,
    pub(in crate::forensics) uses: Vec<DnsAddressUse>,
    pub(super) pending: BTreeMap<QueryKey, Vec<u64>>,
    pub(super) addresses: BTreeMap<(ForensicScope, NetworkAddress), Vec<PendingAddress>>,
    pub(super) max_messages: usize,
    pub(in crate::forensics) candidates_seen: u64,
    pub(in crate::forensics) messages_parsed: u64,
}

impl DnsTracker {
    pub const fn new(max_messages: usize) -> Self {
        Self {
            observations: Vec::new(),
            matches: Vec::new(),
            uses: Vec::new(),
            pending: BTreeMap::new(),
            addresses: BTreeMap::new(),
            max_messages,
            candidates_seen: 0,
            messages_parsed: 0,
        }
    }

    pub fn count(&mut self, decoding: &DnsDecoding) {
        self.candidates_seen += 1;
        self.messages_parsed += u64::from(matches!(decoding, DnsDecoding::Decoded { .. }));
    }

    pub const fn record_count(&self) -> usize {
        self.observations.len() + self.matches.len() + self.uses.len()
    }
}
