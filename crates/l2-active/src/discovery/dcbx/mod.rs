//! Bounded IEEE DCBX advertisement and peer-posture assessment
//!
//! The organizational TLV layouts follow IEEE 802.1Q Annex D as independently
//! decoded by Wireshark `packet-lldp.c` at commit
//! `c26995a9f4a2df22aabf2cebacfbd5bb927eb064`.

mod probe;
mod types;
mod wire;

pub use probe::DcbxProbe;
pub use types::{
    DCBX_MAX_APPLICATIONS, DCBX_MAX_SENDS, DcbxApplication, DcbxApplicationSelector,
    DcbxAssessmentStatus, DcbxError, DcbxEts, DcbxPfc, DcbxProfile, DcbxReport, DcbxTsa,
};
