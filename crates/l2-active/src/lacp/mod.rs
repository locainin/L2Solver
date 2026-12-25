//! Bounded IEEE 802.1AX LACP negotiation and guard assessment

mod probe;
mod report;
mod wire;

pub use probe::{LACP_MAX_SENDS, LacpError, LacpProbe};
pub use report::{LacpClaim, LacpObservation, LacpParticipant, LacpReport, LacpState, LacpSystem};
