//! Active bounded CDP virtual-device advertisement assessment

mod probes;
mod profile;

pub use probes::{CdpAdvertiseProbe, CdpLoadProbe, CdpRefreshProbe};
pub use profile::{
    CDP_LOAD_INTERVAL, CDP_LOAD_MAX_IDENTITIES, CDP_PROBE_INTERVAL, CDP_PROBE_SENDS,
    CDP_REFRESH_MAX_SENDS, CdpProbeError, CdpProfile,
};
