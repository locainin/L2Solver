mod cap;
mod model;
mod plan;
mod validate;

pub(super) use cap::learning_sample;
#[cfg(test)]
use l2_workbench::evidence::{Case, EvidenceStatus};
#[cfg(test)]
use model::EdgeIndex;
pub(super) use model::RecordDiscoveryInputOmissions;
use model::{MAX_OMISSION_EXAMPLES, invalid_work, operational};
pub(in crate::workbench::recovery_executor) use model::{
    RecordCohortKey, RecordCohortOrigin, RecordDiscoveryPlan, RecordFrameInput,
};
#[cfg(test)]
pub(in crate::workbench::recovery_executor) use plan::collect_plan;
#[cfg(test)]
use plan::index_edges;
pub(in crate::workbench::recovery_executor) use plan::{
    apply_input_limits, collect_input_plan, collect_input_plan_excluding,
};
#[cfg(test)]
use serde_json::json;
#[cfg(test)]
use validate::valid_endpoint;

#[cfg(test)]
#[path = "../../../../tests/workbench/recovery_executor/record_discovery/input.rs"]
mod allocation_tests;

#[cfg(test)]
#[path = "../../../../tests/workbench/recovery_record_discovery_input.rs"]
mod tests;

#[cfg(test)]
#[path = "../../../../tests/workbench/recovery_record_ancestry.rs"]
mod ancestry_tests;
