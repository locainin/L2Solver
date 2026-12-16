//! Bounded Cisco `PAgP` information-PDU assessment

mod probe;
mod report;
mod wire;

pub use probe::{
    PAGP_MAX_SENDS, PagpError, PagpFlags, PagpLearnCapability, PagpParticipant, PagpProbe,
};
pub use report::{PagpClaim, PagpObservation, PagpReport};
