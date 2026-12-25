//! Summarize completed candidate work without retaining candidate histories

mod candidate;
mod cohort;
mod funnel;

pub(super) use candidate::record_candidate;
#[cfg(test)]
use candidate::{funnel_candidate_outcome, validated_full_input_digest};
pub(super) use cohort::{record_cohort_enqueue, record_cohort_omission};
pub(super) use funnel::{
    FunnelCohortKey, FunnelSchemaReport, record_funnel_schema_report, register_funnel_cohort,
};

#[cfg(test)]
#[path = "../../../tests/workbench/recovery_executor/diagnostics.rs"]
mod tests;
