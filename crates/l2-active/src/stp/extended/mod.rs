//! Bounded typed MSTP and Cisco PVST+ assessment cores

mod mstp;
mod pvst;
mod wire;

pub use mstp::{
    EXTENDED_STP_INTERVAL, EXTENDED_STP_MAX_SENDS, ExtendedStpError, MstpObservation, MstpProbe,
    MstpReport,
};
pub use pvst::{PvstObservation, PvstProbe, PvstReport};
