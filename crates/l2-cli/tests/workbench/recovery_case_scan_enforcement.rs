use super::*;
use l2_workbench::{
    evidence::{ByteMapping, Case, Edge, EvidenceStatus, SourceRange},
    protocol::{FramingKind, ProtocolLimits, RecordSchemaProposalLimits},
};
use serde_json::json;
use std::error::Error;

use support::{TestResult, case_with_invalidated_record_snapshot, case_with_materialized_frame};

#[path = "recovery_case_scan_enforcement/bounds_and_index.rs"]
mod bounds_and_index;
#[path = "recovery_case_scan_enforcement/snapshots_and_scans.rs"]
mod snapshots_and_scans;
#[path = "recovery_case_scan_enforcement/support.rs"]
mod support;
