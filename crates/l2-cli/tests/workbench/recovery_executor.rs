use super::validation::ValidationDecision;
use super::{
    CaseIndex, Executor, RecoveryExecutionError, RecoveryExecutionPolicy, RecoveryOmission,
    RecoveryPlan, TransformExplorationBudget, discovery_input_coverage_complete, execute,
    normal_policy, report_details_complete, search_exhaustive_within_plan,
};
use crate::workbench::framing_materialize::FramingSelectionBasis;
use crate::workbench::{decode::service::DecodeBatchLimits, expand::ExpansionLimits};
use l2_workbench::{
    derivation::{
        Base64Alphabet, Base64Padding, Constraint, DerivationLimits, HexCase, Operation, Recipe,
    },
    evidence::{
        ByteMapping, Case, Edge, EvidenceError, EvidenceStatus, MAX_EDGES, MAX_NODE_DETAILS_BYTES,
        MAX_NODES, SourceRange,
    },
    protocol::FramingKind,
    recovery::{
        RecoveryCandidate, RecoveryCandidateId, RecoveryCandidateState, RecoveryCoordinator,
        RecoveryError, RecoveryResource, RecoveryResourcePolicy, RecoveryResult, RecoveryStage,
        RecoveryTask, proposals::TransformProposalBudget,
    },
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    error::Error,
};

use record_batch_cycles::{
    contextual_frame_view_count, equivalent_record_batch_count, shared_frame_transform_count,
};
use record_batch_limits::{
    assert_total_input_record_provenance, successful_total_input_record_candidates,
    total_input_bytes_record_schema, total_input_limit_batch_inputs,
};
use record_batch_malformed::{
    assert_bad_frame_excluded, assert_record_object_bytes,
    assert_transform_has_no_sibling_frame_link, assert_transformed_record_batch,
    record_batch_receipt, record_receipt_report, successful_frame_transform,
};
use record_batches::decoding_receipt_for_output;
use support_fixtures::{
    base64_decode_recipe, base64_hex_framed_record_bytes, candidate_record_schema,
    framed_record_bytes, framed_record_schema, framing_receipt_for_view, hex_plan, hex_recipe,
    hexadecimal_bytes, is_terminal, only_transform, recover_in_order, source, stored_zip,
    validated_input_bytes,
};
pub(super) use support_fixtures::{mapped_tcp_run, stored_zip_entries};
pub(super) use support_policy::tiny_png;
use support_policy::{
    assert_speculative_transform_quota, blob_id, derived_from, fill_edges_to_quota, finish_derived,
    hex_bytes, hex_encode, png, policy, queued, running_executor, xor,
};

#[path = "recovery_transform_discovery.rs"]
mod transform_discovery;

#[path = "recovery_case_quota.rs"]
mod case_quota;

#[path = "recovery_derived_discovery.rs"]
mod derived_discovery;

#[path = "recovery_executor_evidence.rs"]
mod case_evidence;

#[path = "recovery_executor/expansion_and_depth.rs"]
mod expansion_and_depth;
#[path = "recovery_executor/framing_and_budgets.rs"]
mod framing_and_budgets;
#[path = "recovery_executor/large_sources_and_validation.rs"]
mod large_sources_and_validation;
#[path = "recovery_executor/quotas.rs"]
mod quotas;
#[path = "recovery_executor/record_batch_cycles.rs"]
mod record_batch_cycles;
#[path = "recovery_executor/record_batch_limits.rs"]
mod record_batch_limits;
#[path = "recovery_executor/record_batch_malformed.rs"]
mod record_batch_malformed;
#[path = "recovery_executor/record_batches.rs"]
mod record_batches;
#[path = "recovery_executor/status_and_transactions.rs"]
mod status_and_transactions;
#[path = "recovery_executor/support_fixtures.rs"]
mod support_fixtures;
#[path = "recovery_executor/support_policy.rs"]
mod support_policy;
