mod identity;
mod profiles;
mod work;

#[cfg(test)]
use identity::{
    candidate_task_identity_byte_budget, candidate_task_identity_templates,
    maximum_task_identity_bytes, serialized_task_identity_bytes,
    transform_proposal_identity_byte_budget,
};
#[cfg(test)]
pub(super) use profiles::{DEFAULT_MEMORY_LIMIT_BYTES, normal_policy, transform_proposal_capacity};
pub(super) use profiles::{policy_for_profile, resolve_policy};
pub(super) use work::{source_priority, task_templates_for_node};

#[cfg(test)]
#[path = "../../../tests/workbench/recovery_identity_policy.rs"]
mod identity_budget_tests;
