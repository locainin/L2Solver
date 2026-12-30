use super::{
    RecoveryExecutionError, RecoveryExecutionOutcome, RecoveryExecutionPolicy, RecoveryOmission,
    RecoveryPlan, execute,
    test_support::{
        TestResult, add_edge, capture, capture_with_size, decode_json_node,
        fill_case_edges_to_quota, fill_case_nodes_to_quota, tcp_coverage,
    },
};
use l2_workbench::{
    evidence::{
        ByteMapping, Case, EvidenceStatus, MAX_EDGES, MAX_NODES, MAX_REASON_BYTES, SourceRange,
    },
    protocol::{
        ByteRunSample, Direction, FramingKind, MessageContext, ProtocolLimits,
        bootstrap_framing_with_execution_plan, bootstrap_framing_with_limits,
    },
    recovery::{
        RecoveryCandidate, RecoveryCandidateState, RecoveryInput, RecoveryResource, RecoveryResult,
        RecoveryTask,
    },
};
use serde_json::{Value, json};
use std::collections::BTreeSet;

use support::{
    IRRELEVANT_EDGE_REASON, IRRELEVANT_EDGE_RELATION, TcpRunOpts, TcpRunState, add_tcp_direction,
    add_tcp_run, add_tcp_run_state, add_tcp_run_to_direction, add_unresolved_tcp_runs,
    assert_bootstrap_split, assert_input_omission, assert_input_sessions,
    assert_materialized_framing_receipt, assert_only_report_details_omitted, candidate_origins,
    disable_root_expansion, discovery_candidate, discovery_report_for, discovery_report_node,
    episode_for_run, field, framing_case_with_irrelevant_edges, framing_plan, framing_policy, item,
    observed_parent, run_framing,
};

#[path = "recovery_framing_cohort_transitions.rs"]
mod cohort_transitions;

#[path = "recovery_framing_discovery/budgets_and_receipts.rs"]
mod budgets_and_receipts;
#[path = "recovery_framing_discovery/cohorts_and_ancestry.rs"]
mod cohorts_and_ancestry;
#[path = "recovery_framing_discovery/coverage_gaps.rs"]
mod coverage_gaps;
#[path = "recovery_framing_discovery/delimiters.rs"]
mod delimiters;
#[path = "recovery_framing_discovery/length_prefix.rs"]
mod length_prefix;
#[path = "recovery_framing_discovery/paged_frames.rs"]
mod paged_frames;
#[path = "recovery_framing_discovery/paged_transforms.rs"]
mod paged_transforms;
#[path = "recovery_framing_discovery/support.rs"]
mod support;

#[path = "recovery_framing_discovery/http_chunk_limit.rs"]
mod http_chunk_limit;
