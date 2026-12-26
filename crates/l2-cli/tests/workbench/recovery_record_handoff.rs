use l2_workbench::evidence::{Case, EvidenceStatus, Node};
use serde_json::Value;
use std::{collections::BTreeSet, error::Error, io};

pub(super) use gate_and_frames::assert_exact_raw_handoff;
use helpers::{
    TestResult, evidence_error, json_blob, node_bytes, require, required_node, required_string,
    required_u64, required_u64_array, required_u64_set, unique_observed_parent,
};
use receipt_and_candidates::{
    assert_candidate_and_validation, assert_gate_input_partition, assert_parse_receipt,
    assert_schema_selected_from_gate,
};

#[path = "recovery_record_handoff/gate_and_frames.rs"]
mod gate_and_frames;
#[path = "recovery_record_handoff/helpers.rs"]
mod helpers;
#[path = "recovery_record_handoff/receipt_and_candidates.rs"]
mod receipt_and_candidates;
