use super::artifact_collection::{ArtifactCollection, ArtifactLimits};
use super::processing::{PendingCase, process_case_batch};
use crate::{
    arguments::{RecoveryOptions, RecoveryProfile},
    export::recovery_cache::RecoveryContext,
};
use l2_workbench::{
    job::{Counter, Job, MemoryBudget, MemoryClass},
    reconstruction::Limits,
};
use support::{recovered_test_context, two_udp_flows};

#[path = "collection/artifacts.rs"]
mod artifacts;
#[path = "case_snapshot.rs"]
mod case_snapshot_tests;
#[path = "native_validation_memory.rs"]
mod native_validation_memory;
#[path = "collection/omissions.rs"]
mod omissions;
#[path = "processing.rs"]
mod processing_tests;
#[path = "collection/scoped_cache.rs"]
mod scoped_cache_tests;
#[path = "collection/support.rs"]
mod support;
#[path = "collection/workers.rs"]
mod workers;
