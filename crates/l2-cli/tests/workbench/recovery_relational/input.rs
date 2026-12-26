use super::*;
use crate::workbench::recovery_executor::framing_discovery::{
    collect_plan, range_covered_by_native_messages,
};
use l2_workbench::{
    application::{ParseContext, http::decode_http},
    evidence::{Edge, EvidenceStatus},
    protocol::ProtocolLimits,
};
use serde_json::json;
use std::error::Error;

use support::{collect_tiny_cohorts, input};

use native_coverage::collect_with_native_coverage;

#[path = "input/admission.rs"]
mod admission;
#[path = "input/native_coverage.rs"]
mod native_coverage;
#[path = "input/support.rs"]
mod support;
