//! Bounded authenticated VXLAN data-plane and MAC-mobility assessments

mod probe;

pub use probe::{
    VXLAN_MAX_MOBILITY_STEPS, VXLAN_MAX_VNI, VXLAN_MIN_INTERVAL, VXLAN_UDP_PORT,
    VxlanAuthenticatedStep, VxlanCanaryStep, VxlanEndpoint, VxlanFrames, VxlanFramesIter,
    VxlanObservation, VxlanOutcome, VxlanProbe, VxlanProbeError, VxlanReport,
};
