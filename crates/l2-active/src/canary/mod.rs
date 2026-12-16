//! Authenticated Layer-2 canary transmission and verification (`EtherType 0x88b5`)

mod plan;
mod report;
mod session;

pub use plan::{
    BROADCAST_MAC, CANARY_FRAME_LEN, CanaryEncapsulation, CanaryMonitor, CanaryPlanError, CanaryTx,
};
pub use report::{CanaryObservation, CanaryReport};
