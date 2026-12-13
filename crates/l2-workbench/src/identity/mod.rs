//! Explicit identity and clock evidence connects observations without guessing ownership

mod clocks;
mod engine;
mod model;
mod observations;
mod types;
mod validation;

pub use engine::{correlate, event_identity};
pub use model::{
    ClockCalibration, ComparisonRequest, CorrelationOptions, CorrelationPlan, CorrelationReport,
    HeaderAssociation, IdentityBinding, IdentityCandidate, IdentityGroup, ParticipantResolution,
    ParticipantRole, ResolutionStatus, ResolvedEvent, TimeComparison, TimeInterval, TimeRelation,
};
pub use types::{CorrelationError, Result};
use types::{Work, invalid};
