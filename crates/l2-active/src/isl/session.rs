//! Collect scoped ISL candidates without transmitting

use super::{IslObservation, IslReport, wire};

define_simple_monitor!(
    /// One bounded receive-only ISL observation window
    pub struct IslMonitor -> IslReport,
    classify = |frame| {
        wire::classify(frame.bytes()).map(|evidence| IslObservation { frame, evidence })
    }
);
