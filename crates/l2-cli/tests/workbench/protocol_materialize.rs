use super::support::run;
use l2_workbench::evidence::{ByteMapping, Case, EvidenceStatus, SourceRange, clip_byte_mappings};
use serde_json::json;
use std::{error::Error, process::Command};

use support::{
    blob_bytes, empty_zip, mapping_shapes, node_bytes_by_kind, overlapping_run_case, tcp_run_case,
    tcp_run_id,
};

#[path = "protocol_materialize/rules.rs"]
mod rules;
#[path = "protocol_materialize/support.rs"]
mod support;
#[path = "protocol_materialize/tails_and_overlap.rs"]
mod tails_and_overlap;
