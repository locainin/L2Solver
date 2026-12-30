use super::{RecoveryPlan, execute, policy, source};
use crate::workbench::recovery_executor::{
    RecoveryExecutionOutcome, RecoveryOmission,
    test_support::{
        TestResult, add_edge, capture_with_size, decode_json_node, node_blob_bytes, tcp_coverage,
    },
};
use l2_workbench::{
    derivation::{Operation, Recipe},
    evidence::{ByteMapping, Case, EvidenceStatus, MAX_EDGES, Node, SourceRange},
    protocol::FramingKind,
    recovery::{
        RecoveryCandidate, RecoveryCandidateState, RecoveryResource, RecoveryResult, RecoveryTask,
    },
};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};

use assertions::{assert_derived_frames_and_records, assert_tcp_context_ancestry};
use fixtures::{
    DERIVED_TEST_MAX_DEPTH, TcpContext, add_http_coverage, add_tcp_context, base64_decode_recipe,
    base64_encode, candidate_origins, contextual_outputs, delimited_records, frames_for_one_view,
    has_ancestor, merged_base64_transform, merged_context_policy, source_input,
};

#[path = "recovery_derived_discovery/assertions.rs"]
mod assertions;
#[path = "recovery_derived_discovery/fixtures.rs"]
mod fixtures;
#[path = "recovery_derived_discovery/paged.rs"]
mod paged;
#[path = "recovery_derived_discovery/tests.rs"]
mod tests;
