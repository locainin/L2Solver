use super::support::{path_arg, run, save_case};
use l2_workbench::evidence::{Case, Node};
use serde_json::{Value, json};
use std::{error::Error, fs, process::Output};

use support::{
    TestResult, default_schema, find_node, node_bytes, record_receipt, record_stream, run_records,
    run_records_ok, until_end_schema,
};

#[path = "records/assembly_and_limits.rs"]
mod assembly_and_limits;
#[path = "records/receipts_and_summaries.rs"]
mod receipts_and_summaries;
#[path = "records/support.rs"]
mod support;
