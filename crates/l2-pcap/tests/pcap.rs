//! Consolidated integration test suite for `l2-pcap`

#[path = "../../../tests/fixtures/captures.rs"]
pub mod captures;
pub mod common;
pub mod support;

#[path = "suite/collection.rs"]
mod collection;
#[path = "suite/error.rs"]
mod error;
#[path = "suite/link_type.rs"]
mod link_type;
#[path = "suite/linux_identity.rs"]
mod linux_identity;
#[path = "suite/pcapng.rs"]
mod pcapng;
#[path = "suite/pcapng_budget.rs"]
mod pcapng_budget;
#[path = "suite/pcapng_loss.rs"]
mod pcapng_loss;
#[path = "suite/pcapng_options.rs"]
mod pcapng_options;
#[path = "suite/pcapng_packets.rs"]
mod pcapng_packets;
#[path = "suite/reader.rs"]
mod reader;
#[path = "suite/source.rs"]
mod source;
#[path = "suite/writer.rs"]
mod writer;
