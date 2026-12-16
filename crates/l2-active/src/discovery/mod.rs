//! Bounded LLDP/CDP observation and typed CDP advertisement assessment

mod dcbx;
mod decode;
mod lldp_med;
mod lldp_wire;
mod probe;
mod report;
mod session;

pub use dcbx::{
    DCBX_MAX_APPLICATIONS, DCBX_MAX_SENDS, DcbxApplication, DcbxApplicationSelector,
    DcbxAssessmentStatus, DcbxError, DcbxEts, DcbxPfc, DcbxProbe, DcbxProfile, DcbxReport, DcbxTsa,
};
pub use lldp_med::{
    LLDP_MED_MAX_SENDS, LldpMedApplication, LldpMedAssessmentStatus, LldpMedError, LldpMedProbe,
    LldpMedProfile, LldpMedReport,
};
pub use probe::{
    CDP_LOAD_INTERVAL, CDP_LOAD_MAX_IDENTITIES, CDP_PROBE_INTERVAL, CDP_PROBE_SENDS,
    CDP_REFRESH_MAX_SENDS, CdpAdvertiseProbe, CdpLoadProbe, CdpProbeError, CdpProfile,
    CdpRefreshProbe,
};
pub use report::{
    DiscoveryDisposition, DiscoveryIdentity, DiscoveryObservation, DiscoveryProtocol,
    DiscoveryReport, DiscoveryStatus, IdentityAssessment,
};
pub use session::{DiscoveryMonitor, MAX_OBSERVATIONS};
