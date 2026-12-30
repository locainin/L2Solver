mod collect;
mod http;
mod plan;

pub(super) use plan::HttpChunkLimit;

pub(in crate::workbench::recovery_executor) use collect::collect_plan;
pub(in crate::workbench::recovery_executor) use http::range_covered_by_native_messages;
pub(in crate::workbench::recovery_executor) use plan::{
    FramingCohortKey, FramingDiscoveryPlan, FramingInput, NativeHttpCoverage,
};

#[cfg(test)]
use l2_workbench::{
    evidence::{Case, EvidenceStatus},
    protocol::ProtocolLimits,
};

#[cfg(test)]
#[path = "../../../../tests/workbench/recovery_framing_ancestry.rs"]
mod ancestry_tests;
