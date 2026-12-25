//! Collect DTP candidates without transmitting

use super::{DtpObservation, DtpReport, wire};

define_simple_monitor!(
    /// One bounded receive-only DTP observation window
    pub struct DtpMonitor -> DtpReport,
    classify = |frame| {
        wire::classify(frame.bytes()).map(|evidence| DtpObservation { frame, evidence })
    }
);
