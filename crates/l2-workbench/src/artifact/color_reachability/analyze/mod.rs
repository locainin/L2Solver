//! Pixel reachability classification, limits, and connected-component reporting

mod engine;
mod model;

pub use engine::analyze_rgb_reachability;
pub use model::{
    MAX_PIXEL_REACHABILITY_REPORT_BYTES, MAX_PIXEL_REACHABILITY_WORK_BYTES, PixelBounds,
    PixelComponent, PixelConnectivity, PixelCoordinate, PixelReachabilityLimits,
    RgbReachabilityError, RgbReachabilityReport,
};
