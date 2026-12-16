//! Bounded RFC 5171 Cisco UDLD probe and echo assessment

mod probe;
mod report;
mod wire;

pub use probe::{UDLD_MAX_SENDS, UdldError, UdldProbe};
pub use report::{UdldClaim, UdldFlags, UdldIdentity, UdldObservation, UdldOpcode, UdldReport};
