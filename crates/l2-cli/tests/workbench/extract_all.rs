use super::support::{path_arg, run, save_case, stored_zip};
use l2_workbench::evidence::{Case, Edge, EvidenceStatus, Node};
use serde_json::{Value, json};
use std::{
    error::Error,
    fs,
    path::{Path, PathBuf},
    process::Output,
};
use tempfile::TempDir;

use support::{
    ExportRun, TestResult, add_edge, add_parsed_structure, add_signature_evidence,
    assemble_records_case, assert_fields, assert_observed_edge, assert_recovered_summary,
    assert_validation_entry, blob_bytes, encoded_png, expand_selected, find_node, manifest_node,
    node_blob, node_for_detail, run_extract_all, signature_details,
};

#[path = "extract_all/artifacts_and_records.rs"]
mod artifacts_and_records;
#[path = "extract_all/support.rs"]
mod support;
#[path = "extract_all/validation_and_destinations.rs"]
mod validation_and_destinations;
