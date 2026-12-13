//! Recursive artifact expansion with explicit budgets and evidence relationships

mod archive;
mod der;
mod engine;
mod png;

#[cfg(test)]
#[path = "../../../tests/workbench/expand_memory.rs"]
mod memory_tests;
#[cfg(test)]
#[path = "../../../tests/workbench/expand_service.rs"]
mod service_tests;

#[cfg(test)]
use engine::ExpansionFailureKind;
use engine::WorkItem;
pub(super) use engine::{
    CandidateRejection, ExpansionError, ExpansionLimits, ExpansionOutcome, ExpansionService,
    ZIP_MEMBER_NAME_PREVIEW_BYTES, encode_hex, run,
};
