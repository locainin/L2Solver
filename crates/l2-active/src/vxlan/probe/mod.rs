//! Typed RFC 7348 frames carrying fixed authenticated inner canaries

mod session;
mod types;
mod wire;

pub use session::{VxlanFrames, VxlanFramesIter, VxlanProbe};
pub use types::{
    VXLAN_MAX_MOBILITY_STEPS, VXLAN_MAX_VNI, VXLAN_MIN_INTERVAL, VXLAN_UDP_PORT,
    VxlanAuthenticatedStep, VxlanCanaryStep, VxlanEndpoint, VxlanObservation, VxlanOutcome,
    VxlanProbeError, VxlanReport,
};
