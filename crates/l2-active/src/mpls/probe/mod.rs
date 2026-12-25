//! Active single- or double-label MPLS transport assessments

mod probes;
mod types;
mod wire;

pub use probes::{MplsIcmpEchoProbe, MplsTcpSynProbe, MplsUdpProbe};
pub use types::{MPLS_PROBE_SENDS, MplsProbeError, MplsProbeLabels};
