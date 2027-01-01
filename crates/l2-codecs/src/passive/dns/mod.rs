//! Bounded DNS wire layouts with literal names, record sections, and source ranges
//!
//! Decoding does not establish server authenticity, DNSSEC validity, or host acceptance

mod model;
mod name;
mod parse;
mod records;

pub use self::model::{
    DnsDecoding, DnsError, DnsErrorKind, DnsMessage, DnsName, DnsQuestion, DnsRange, DnsRecord,
    DnsSection, DnsValue,
};
pub use self::parse::{
    MAX_ENTRIES, MAX_MESSAGE_BYTES, decode, decode_mdns, mdns_udp_message, udp_message,
};
