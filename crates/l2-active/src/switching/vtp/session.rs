//! Collect VTP candidates without transmitting

use super::{VtpObservation, VtpReport, wire};

define_simple_monitor!(
    /// One bounded receive-only VTP observation window
    pub struct VtpMonitor -> VtpReport,
    classify = |frame| {
        wire::classify(frame.bytes()).map(|evidence| VtpObservation { frame, evidence })
    }
);
