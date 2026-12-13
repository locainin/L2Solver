//! Stateful evaluation of authenticated canary observations

mod engine;
mod support;
mod types;

pub use self::engine::Evaluator;
pub use self::types::{
    AbsenceEvidence, ArrivalEvidence, CaptureQuality, EvaluationContext, EvaluationReport,
    EvaluationStatus, ObservationDisposition, ObservationRejection, RuleResult,
};
