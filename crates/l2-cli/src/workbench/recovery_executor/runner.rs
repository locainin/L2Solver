//! Fixed-point recovery executor runner, progress tracking, and incremental case index

mod case_index;
mod execute;
mod executor;

pub(super) use case_index::{
    CaseIndex, CaseIndexCursor, ContextualDecodingViewKey, contextual_view_key,
};
#[cfg(test)]
pub use execute::recover_case;
pub use execute::recover_case_with_job;
pub(super) use execute::{
    CONTEXT_REASON, DERIVED_REASON, PROPOSED_BY_REASON, RECORD_SCHEMA_SELECTED_FROM_REASON,
    RESULT_REASON, record_candidate_progress,
};
#[cfg(test)]
pub(super) use execute::{
    discovery_input_coverage_complete, drain_candidate_frontier, execute, execute_executor,
    execute_internal, new_executor, report_details_complete, search_exhaustive_within_plan,
};
pub(super) use executor::{Executor, JsonReceiptSpec};
#[cfg(test)]
pub(super) use executor::{JobProgress, finish_executor};
