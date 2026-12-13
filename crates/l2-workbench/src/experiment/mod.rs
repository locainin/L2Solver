//! Bounded, explicit byte mutations for offline protocol-shape experiments
//!
//! Every parser result remains a candidate observation; this module never
//! executes recovered bytes or contacts a non-loopback target

mod engine;
mod loopback;
mod mutation;
mod plan;
mod report;
mod types;

pub use engine::run;
pub use plan::{Mutation, MutationPlan};
pub use report::{
    CandidateSummary, ExperimentMode, ExperimentOutcome, ExperimentReport, ExperimentStatus,
    ExperimentStep, MutationFailure, ParserSummary, TransportReceipt,
};
pub use types::{
    ExperimentError, MAX_INPUT_BYTES, MAX_MUTATIONS, MAX_OUTPUT_BYTES, MAX_PLAN_BYTES,
    MAX_TOTAL_BYTES,
};
