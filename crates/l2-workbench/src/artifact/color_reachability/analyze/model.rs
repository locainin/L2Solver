//! Limits, geometry descriptors, reports, and errors for RGB reachability analysis

use super::super::{FixedPointYcbcrModel, TOTAL_RGB_COLORS};
use core::fmt;
use std::mem::size_of;

/// Default ceiling for exact pixel coordinates and component metadata
pub const MAX_PIXEL_REACHABILITY_REPORT_BYTES: usize = 64 * 1024 * 1024;
/// Default ceiling for the work bitmap and active flood-fill stack
pub const MAX_PIXEL_REACHABILITY_WORK_BYTES: usize =
    TOTAL_RGB_COLORS * size_of::<usize>() + TOTAL_RGB_COLORS.div_ceil(8);

/// Resource budgets for pixel classification and connected-component analysis
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PixelReachabilityLimits {
    /// Largest decoded image accepted by the analyzer
    pub max_pixels: usize,
    /// Largest work bitmap and active flood-fill stack
    pub max_work_bytes: usize,
    /// Largest retained coordinates and component report
    pub max_report_bytes: usize,
}

impl Default for PixelReachabilityLimits {
    fn default() -> Self {
        Self {
            max_pixels: TOTAL_RGB_COLORS,
            max_work_bytes: MAX_PIXEL_REACHABILITY_WORK_BYTES,
            max_report_bytes: MAX_PIXEL_REACHABILITY_REPORT_BYTES,
        }
    }
}

/// Pixel adjacency rule used when counting unreachable color components
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PixelConnectivity {
    /// Pixels connect through shared edges
    Four,
    /// Pixels connect through shared edges or corners
    Eight,
}

/// Exact unsigned coordinate in a decoded image
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PixelCoordinate {
    /// Zero-based horizontal coordinate
    pub x: u32,
    /// Zero-based vertical coordinate
    pub y: u32,
}

/// Inclusive bounds around one connected component
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PixelBounds {
    /// Smallest horizontal coordinate in the component
    pub min_x: u32,
    /// Smallest vertical coordinate in the component
    pub min_y: u32,
    /// Largest horizontal coordinate in the component
    pub max_x: u32,
    /// Largest vertical coordinate in the component
    pub max_y: u32,
}

/// One component's range inside the report's coordinate array
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PixelComponent {
    /// Start offset into `RgbReachabilityReport::unreachable_pixels`
    pub pixel_start: usize,
    /// Number of coordinates in this component
    pub pixel_count: usize,
    /// Inclusive coordinate bounds for this component
    pub bounds: PixelBounds,
}

/// Source-bound record of RGB colors outside one complete conversion model
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RgbReachabilityReport {
    pub(super) source_sha256: String,
    pub(super) width: u32,
    pub(super) height: u32,
    pub(super) model: FixedPointYcbcrModel,
    pub(super) connectivity: PixelConnectivity,
    pub(super) reachable_pixel_count: usize,
    pub(super) unreachable_pixels: Vec<PixelCoordinate>,
    pub(super) components: Vec<PixelComponent>,
}

impl RgbReachabilityReport {
    /// SHA-256 digest of the exact encoded PNG source
    #[must_use]
    pub fn source_sha256(&self) -> &str {
        &self.source_sha256
    }

    /// Source image width in pixels
    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Source image height in pixels
    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Exact fixed-point model applied to every RGB sample
    #[must_use]
    pub const fn model(&self) -> FixedPointYcbcrModel {
        self.model
    }

    /// Connectivity rule used for the component report
    #[must_use]
    pub const fn connectivity(&self) -> PixelConnectivity {
        self.connectivity
    }

    /// Number of pixels whose RGB value belongs to the enumerated set
    #[must_use]
    pub const fn reachable_pixel_count(&self) -> usize {
        self.reachable_pixel_count
    }

    /// Number of pixels whose RGB value is outside the enumerated set
    #[must_use]
    pub const fn unreachable_pixel_count(&self) -> usize {
        self.unreachable_pixels.len()
    }

    /// Exact coordinates, grouped into consecutive component ranges
    #[must_use]
    pub fn unreachable_pixels(&self) -> &[PixelCoordinate] {
        &self.unreachable_pixels
    }

    /// Connected components in the same order as their coordinate ranges
    #[must_use]
    pub fn components(&self) -> &[PixelComponent] {
        &self.components
    }

    /// Coordinates belonging to one component descriptor
    #[must_use]
    pub fn component_pixels(&self, component: &PixelComponent) -> Option<&[PixelCoordinate]> {
        let end = component.pixel_start.checked_add(component.pixel_count)?;
        self.unreachable_pixels.get(component.pixel_start..end)
    }

    /// Retained report bytes measured from the actual vector capacities
    #[must_use]
    pub const fn report_bytes(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.source_sha256.capacity())
            .saturating_add(
                self.unreachable_pixels
                    .capacity()
                    .saturating_mul(size_of::<PixelCoordinate>()),
            )
            .saturating_add(
                self.components
                    .capacity()
                    .saturating_mul(size_of::<PixelComponent>()),
            )
    }
}

/// Invalid, inconsistent, or over-budget RGB reachability analysis
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RgbReachabilityError {
    /// One or more configured analysis budgets were zero
    InvalidLimits,
    /// The model conversion count exceeded the configured complete-enumeration budget
    ConversionBudgetExceeded { required: u64, maximum: u64 },
    /// The complete RGB membership bitmap exceeded the configured byte budget
    SetBudgetExceeded { required: usize, maximum: usize },
    /// The decoded image exceeded the configured pixel budget
    PixelLimitExceeded { pixels: usize, maximum: usize },
    /// The analysis bitmap or flood-fill stack exceeded the work budget
    WorkBudgetExceeded { required: usize, maximum: usize },
    /// Exact coordinates and component descriptors exceeded the report budget
    ReportBudgetExceeded { required: usize, maximum: usize },
    /// The decoded image's canonical channel storage was inconsistent
    InvalidImageData,
    /// A bounded allocation could not be reserved
    AllocationFailed,
}

impl fmt::Display for RgbReachabilityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => formatter.write_str("RGB reachability limits must be positive"),
            Self::ConversionBudgetExceeded { required, maximum } => write!(
                formatter,
                "conversion model requires {required} samples; maximum is {maximum}"
            ),
            Self::SetBudgetExceeded { required, maximum } => write!(
                formatter,
                "reachable RGB set requires {required} bytes; maximum is {maximum}"
            ),
            Self::PixelLimitExceeded { pixels, maximum } => {
                write!(formatter, "image has {pixels} pixels; maximum is {maximum}")
            }
            Self::WorkBudgetExceeded { required, maximum } => write!(
                formatter,
                "reachability analysis requires {required} work bytes; maximum is {maximum}"
            ),
            Self::ReportBudgetExceeded { required, maximum } => write!(
                formatter,
                "reachability report requires {required} bytes; maximum is {maximum}"
            ),
            Self::InvalidImageData => {
                formatter.write_str("decoded image channel storage is inconsistent")
            }
            Self::AllocationFailed => formatter.write_str("RGB reachability allocation failed"),
        }
    }
}

impl std::error::Error for RgbReachabilityError {}
