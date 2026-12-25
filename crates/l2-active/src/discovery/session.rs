//! Receive actual discovery advertisements without sending a packet

use super::{DiscoveryObservation, DiscoveryReport, decode};

/// Maximum recognized discovery frames retained by one bounded operation
pub const MAX_OBSERVATIONS: usize = crate::session::MAX_OBSERVATIONS;

define_simple_monitor!(
    /// One bounded receive-only discovery collection
    pub struct DiscoveryMonitor -> DiscoveryReport,
    classify = |frame| {
        decode::decode(frame.bytes()).map(|decoded| DiscoveryObservation::new(frame, decoded))
    }
);
