//! File-order DHCP exchanges. Only aggregate counts and durations leave the recorder

use super::timing::{Intervals, Key, MAX_KEYS};
use l2_codecs::passive::NetworkAddress;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Default, Serialize)]
pub(super) struct Exchanges {
    transactions: BTreeMap<&'static str, Totals>,
    duplicates: u64,
    out_of_order: u64,
    invalid_options: u64,
    limit: u64,
    // Keep closed exchanges too, so replayed replies never increase completion rates
    #[serde(skip)]
    tracked: BTreeMap<(Key, Option<[u8; 32]>), Exchange>,
}

#[derive(Default, Serialize)]
struct Totals {
    started: u64,
    completed: u64,
    failed: u64,
    incomplete: u64,
    completion_bps: u64,
    failure_bps: u64,
    #[serde(flatten)]
    timing: Intervals,
}

impl Totals {
    const fn update(&mut self) {
        // Basis points use all observed starts, including those still open at EOF
        self.incomplete = self.started - self.completed - self.failed;
        self.completion_bps = self.completed * 10_000 / self.started;
        self.failure_bps = self.failed * 10_000 / self.started;
    }

    fn finish(&mut self, failed: bool, start: Option<i128>, end: Option<i128>) {
        if failed {
            self.failed += 1;
        } else {
            self.completed += 1;
        }
        self.update();
        // Include time to a negative answer, but never turn reversed clocks into latency
        self.timing.add(start, end);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Awaiting {
    Offer,
    Request,
    Ack,
    Advertise,
    RapidCommit,
    Reply,
    Closed,
}

struct Exchange {
    name: &'static str,
    start: Option<i128>,
    next: Awaiting,
    seen: u16,
}

fn opening(
    key: &Key,
    kind: u8,
    body: &[u8],
    destination: NetworkAddress,
    rapid: bool,
) -> Option<(&'static str, Awaiting)> {
    match (key, kind) {
        (Key::V4(..), 1) => Some(("v4_dora", Awaiting::Offer)),
        // ciaddr identifies a bound client. The BOOTP broadcast flag specifies reply
        // delivery, so distinguishing renew from rebind requires the IP destination
        (Key::V4(..), 3) if body.get(12..16)? != [0; 4] => {
            // Relayed requests can have a new IP destination on the server leg
            let name = match destination {
                NetworkAddress::Ipv4(ip) if body.get(24..28)? == [0; 4] => match ip {
                    [255, 255, 255, 255] => "v4_rebind",
                    [1..=223, ..] => "v4_renew",
                    _ => "v4_renew_or_rebind",
                },
                _ => "v4_renew_or_rebind",
            };
            Some((name, Awaiting::Ack))
        }
        (Key::V4(..), 3) => Some(("v4_request", Awaiting::Ack)),
        (Key::V4(..), 8) => Some(("v4_inform", Awaiting::Ack)),
        (Key::V6(..), 1) => Some((
            "v6_solicit",
            if rapid {
                Awaiting::RapidCommit
            } else {
                Awaiting::Advertise
            },
        )),
        (Key::V6(..), kind) => reply_operation(kind).map(|name| (name, Awaiting::Reply)),
        _ => None,
    }
}

const fn reply_operation(kind: u8) -> Option<&'static str> {
    match kind {
        3 => Some("v6_request"),
        4 => Some("v6_confirm"),
        5 => Some("v6_renew"),
        6 => Some("v6_rebind"),
        8 => Some("v6_release"),
        9 => Some("v6_decline"),
        11 => Some("v6_information_request"),
        _ => None,
    }
}

impl Exchanges {
    pub(super) fn observe(
        &mut self,
        key: Key,
        kind: u8,
        body: &[u8],
        destination: NetworkAddress,
        time: Option<i128>,
    ) {
        // One-way messages and server-initiated Reconfigure have no matching reply
        let options = match (&key, kind) {
            (Key::V4(..), 1..=3 | 5 | 6 | 8) => Options::default(),
            (Key::V6(..), 1..=9 | 11) => {
                let Some(options) = Options::parse(body) else {
                    self.invalid_options += 1;
                    return;
                };
                options
            }
            _ => return,
        };
        self.record(key, kind, body, destination, time, &options);
    }

    fn record(
        &mut self,
        key: Key,
        kind: u8,
        body: &[u8],
        destination: NetworkAddress,
        time: Option<i128>,
        options: &Options,
    ) {
        let pair = (key, options.client);
        let bit = 1u16 << kind;
        if let Some(exchange) = self.tracked.get_mut(&pair) {
            if exchange.seen & bit != 0 {
                self.duplicates += 1;
                return;
            }
            // A Request is a separate DHCPv6 exchange even when the client reuses
            // its Solicit transaction ID after receiving an Advertise
            if exchange.next != Awaiting::Closed || exchange.name != "v6_solicit" || kind != 3 {
                if !exchange.advance(kind, options, time, &mut self.transactions) {
                    self.out_of_order += 1;
                }
                return;
            }
        } else if self.tracked.len() >= MAX_KEYS {
            self.limit += 1;
            return;
        }
        let Some((name, next)) = opening(&pair.0, kind, body, destination, options.rapid) else {
            self.out_of_order += 1;
            return;
        };
        let totals = self.transactions.entry(name).or_default();
        totals.started += 1;
        totals.update();
        self.tracked.insert(
            pair,
            Exchange {
                name,
                start: time,
                next,
                seen: bit,
            },
        );
    }
}

impl Exchange {
    fn advance(
        &mut self,
        kind: u8,
        options: &Options,
        time: Option<i128>,
        totals: &mut BTreeMap<&'static str, Totals>,
    ) -> bool {
        self.next = match (self.next, kind) {
            (Awaiting::Offer, 2) => Awaiting::Request,
            (Awaiting::Request, 3) => Awaiting::Ack,
            (Awaiting::Ack, 5 | 6)
            | (Awaiting::Advertise | Awaiting::RapidCommit, 2)
            | (Awaiting::Reply, 7) => Awaiting::Closed,
            (Awaiting::RapidCommit, 7) if options.rapid => Awaiting::Closed,
            _ => return false,
        };
        self.seen |= 1u16 << kind;
        if self.next == Awaiting::Closed {
            totals.entry(self.name).or_default().finish(
                kind == 6 || options.failed,
                self.start,
                time,
            );
        }
        true
    }
}

#[derive(Default)]
struct Options {
    client: Option<[u8; 32]>,
    rapid: bool,
    failed: bool,
    count: u8,
}

#[derive(Clone, Copy)]
enum Container {
    Message,
    Addresses,
    Prefixes,
    Lease,
}

impl Options {
    fn parse(body: &[u8]) -> Option<Self> {
        let mut options = Self::default();
        options.walk(body.get(4..)?, Container::Message)?;
        Some(options)
    }

    // A single budget spans message, identity associations and lease options
    fn walk(&mut self, mut data: &[u8], parent: Container) -> Option<()> {
        while !data.is_empty() {
            if self.count == 128 {
                return None;
            }
            self.count += 1;
            let (&[a, b, hi, lo], tail) = data.split_first_chunk::<4>()?;
            let (value, rest) = tail.split_at_checked(usize::from(u16::from_be_bytes([hi, lo])))?;
            self.option(parent, u16::from_be_bytes([a, b]), value)?;
            data = rest;
        }
        Some(())
    }

    fn option(&mut self, parent: Container, code: u16, value: &[u8]) -> Option<()> {
        match code {
            1 if matches!(parent, Container::Message)
                && self.client.is_none()
                && value.len() >= 2 =>
            {
                self.client = Some(Sha256::digest(value).into());
                Some(())
            }
            14 if matches!(parent, Container::Message) && value.is_empty() && !self.rapid => {
                self.rapid = true;
                Some(())
            }
            13 => {
                // A failed individual association is not a fully successful exchange
                self.failed |= value.get(..2)? != [0, 0];
                Some(())
            }
            0 | 1 | 14 => None,
            3..=5 | 25 | 26 => self.nested(parent, code, value),
            _ => Some(()),
        }
    }

    fn nested(&mut self, parent: Container, code: u16, value: &[u8]) -> Option<()> {
        let (child, fixed) = match (parent, code) {
            (Container::Message, 3) => (Container::Addresses, 12),
            (Container::Message, 4) => (Container::Addresses, 4),
            (Container::Message, 25) => (Container::Prefixes, 12),
            (Container::Addresses, 5) => (Container::Lease, 24),
            (Container::Prefixes, 26) => (Container::Lease, 25),
            _ => return None,
        };
        self.walk(value.get(fixed..)?, child)
    }
}
