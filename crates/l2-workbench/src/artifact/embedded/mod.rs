//! Bounded embedded PNG and ZIP candidate discovery and validation

mod model;
mod scan;
mod validate;

pub(super) use model::EmbeddedDiscoveryMemoryError;
pub use model::{
    EmbeddedCandidate, EmbeddedDiscoveryError, EmbeddedDiscoveryLimits, EmbeddedDiscoveryOmissions,
    EmbeddedDiscoveryReport, EmbeddedFormat, EmbeddedValidationEvidence, EmbeddedValidationFailure,
};
pub use validate::{discover_embedded_objects, discover_embedded_objects_with_work};
pub(super) use validate::{
    discover_embedded_objects_with_work_and_skip_start,
    discover_embedded_objects_with_work_and_skip_start_with_memory,
};
