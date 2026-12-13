//! DNS header observations and bounded capture-order correlations

mod analyze;
mod answers;
mod matching;
mod model;
mod tracker;
mod uses;

pub use analyze::DnsTracker;
use analyze::{DnsPlan, PendingAddress, QueryKey};
pub use model::{DnsAddressUse, DnsObservation, DnsResponseMatch};
