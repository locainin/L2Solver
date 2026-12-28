//! Literal packet relationships and ordered ARP evidence without intent attribution

mod arp;
mod communications;
mod dns;
mod model;
mod tracker;
mod trailers;

pub use dns::{DnsAddressUse, DnsObservation, DnsResponseMatch};
pub use model::{
    ArpBindingChange, ArpObservation, ForensicReport, ForensicScope, IpCommunication, TrailingData,
    TrailingProtocol,
};
pub use tracker::ForensicTracker;

/// Coverage counters available before sorting or formatting any retained records
#[derive(serde::Serialize)]
pub struct ForensicCounts {
    pub ip_frames_seen: u64,
    pub ip_frames_parsed: u64,
    pub dns_candidates_seen: u64,
    pub dns_messages_parsed: u64,
}
