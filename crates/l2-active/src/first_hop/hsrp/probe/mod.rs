//! Bounded `HSRPv1` Active-role election assessment

mod active;
mod advertisement;
mod types;
mod wire;

pub use active::HsrpActiveProbe;
pub use advertisement::HsrpAdvertisementProbe;
pub use types::{
    HSRP_ACTIVE_FRAME_LEN, HSRP_ACTIVE_INTERVAL, HSRP_ACTIVE_SENDS, HSRP_ADVERTISEMENT_MAX_SENDS,
    HsrpAdvertisementProfile, HsrpProbeError,
};
