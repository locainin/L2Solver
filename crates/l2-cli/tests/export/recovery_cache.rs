use super::{RecoveryCaseKind, RecoveryContext, recovery_key};
use crate::arguments::RecoveryOptions;
use l2_workbench::job::{
    CacheFallbackKind, CacheStage, Counter, Job,
    cache::{Cache, CacheReadPolicy},
};
use std::error::Error;
use support::{assert_cases_equal, case_and_scope, open_cache, previous_recovery_key};

fn recover(
    case: &mut l2_workbench::evidence::Case,
    kind: RecoveryCaseKind,
    scope: &serde_json::Value,
    context: &RecoveryContext<'_>,
) -> super::Result<super::CachedRecovery> {
    super::recover(case, kind, None, scope, context, &std::env::temp_dir())
}

#[path = "recovery_cache/compatibility.rs"]
mod compatibility;
#[path = "recovery_cache/failures.rs"]
mod failures;
#[path = "recovery_cache/integrity.rs"]
mod integrity;
#[path = "recovery_cache/keys_and_validation.rs"]
mod keys_and_validation;
#[path = "recovery_cache/legacy.rs"]
mod legacy;
#[path = "recovery_cache/lifecycle.rs"]
mod lifecycle;
#[cfg(target_os = "linux")]
#[path = "recovery_cache/maintenance_contention.rs"]
mod maintenance_contention;
#[path = "recovery_cache/memory.rs"]
mod memory;
#[path = "recovery_cache/replay.rs"]
mod replay;
#[path = "recovery_cache/support.rs"]
mod support;
#[path = "recovery_cache/writer_conflict.rs"]
mod writer_conflict;
