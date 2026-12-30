use super::support::{case_and_scope, open_cache, previous_recovery_key, prior_three_format_key};
use super::{RecoveryCaseKind, RecoveryContext, recover, recovery_key};
use crate::arguments::{ProgressMode, RecoveryOptions, RecoveryProfile};
use l2_workbench::{
    job::{Counter, Job, cache::CacheReadPolicy},
    sha256,
};
use serde_json::{Value, json};
use std::error::Error;

#[test]
fn cache_key_tracks_scope_profile_and_memory_policy_only() -> Result<(), Box<dyn Error>> {
    let (_, scope) = case_and_scope(b"4142", 17)?;
    let normal = RecoveryOptions::default();
    let normal_key = recovery_key(RecoveryCaseKind::Flow, &scope, &normal)?;

    let mut fast = normal.clone();
    fast.profile = RecoveryProfile::Fast;
    let fast_key = recovery_key(RecoveryCaseKind::Flow, &scope, &fast)?;
    assert_ne!(normal_key, fast_key);

    let mut larger_memory = normal.clone();
    larger_memory.memory_limit = normal.memory_limit + 1;
    let larger_memory_key = recovery_key(RecoveryCaseKind::Flow, &scope, &larger_memory)?;
    assert_ne!(normal_key, larger_memory_key);

    let (_, other_scope) = case_and_scope(b"4142", 18)?;
    let other_scope_key = recovery_key(RecoveryCaseKind::Flow, &other_scope, &normal)?;
    assert_ne!(normal_key, other_scope_key);

    let cohort_key = recovery_key(RecoveryCaseKind::Cohort, &scope, &normal)?;
    assert_ne!(normal_key, cohort_key);

    let (_, other_source_scope) = case_and_scope(b"4143", 17)?;
    let other_source_key = recovery_key(RecoveryCaseKind::Flow, &other_source_scope, &normal)?;
    assert_ne!(normal_key, other_source_key);

    let mut presentation_change = normal;
    presentation_change.refresh = true;
    presentation_change.no_cache = true;
    presentation_change.strict_cache = true;
    presentation_change.progress = ProgressMode::Always;
    presentation_change.jobs = Some(3);
    presentation_change.quiet = true;
    presentation_change.verbosity = 2;
    presentation_change.cache_max_bytes *= 2;
    assert_eq!(
        normal_key,
        recovery_key(RecoveryCaseKind::Flow, &scope, &presentation_change)?
    );
    Ok(())
}

#[test]
fn cache_key_does_not_reuse_the_previous_transform_proposal_policy() -> Result<(), Box<dyn Error>> {
    use l2_workbench::job::cache::{SourceIdentity, StageKey};

    let (_, scope) = case_and_scope(b"4142", 19)?;
    let options = RecoveryOptions::default();
    let source = SourceIdentity::from_sha256(sha256(b"4142"))?;
    let previous_policy = json!({
        "native_case_version": crate::workbench::full_source::NATIVE_CASE_VERSION,
        "kind": "flow",
        "profile": "normal",
        "memory_limit_bytes": options.memory_limit,
        "scope": scope,
    });
    let previous_key = StageKey::new(
        super::super::RECOVERY_STAGE,
        super::super::RECOVERY_STAGE_VERSION,
        super::super::RECOVERY_ALGORITHM,
        &previous_policy,
        &source,
        &[],
    )?;
    assert_ne!(
        recovery_key(RecoveryCaseKind::Flow, &scope, &options)?,
        previous_key
    );
    Ok(())
}

#[test]
fn cache_key_does_not_reuse_results_without_xor_discovery() -> Result<(), Box<dyn Error>> {
    let (_, scope) = case_and_scope(b"4142", 19)?;
    let options = RecoveryOptions::default();
    let old = previous_recovery_key(&scope, &options, super::super::RECOVERY_STAGE_VERSION)?;
    assert_ne!(recovery_key(RecoveryCaseKind::Flow, &scope, &options)?, old);
    Ok(())
}

#[test]
fn stale_recovery_rebuild() -> Result<(), Box<dyn Error>> {
    // Older entries may contain obsolete searches or skips caused by transient memory pressure
    // Through v43, shared and disposable runs could stop at the legacy link limit
    for version in (4..=30).chain(32..super::super::RECOVERY_STAGE_VERSION) {
        assert_previous_recovery_recomputed(version)?;
    }
    Ok(())
}

fn assert_previous_recovery_recomputed(version: u32) -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let cache = open_cache(temporary.path())?;
    let options = RecoveryOptions::default();
    let (mut old_case, scope) = case_and_scope(b"4142", 37)?;
    let mut previous = recover(
        &mut old_case,
        RecoveryCaseKind::Flow,
        &scope,
        &RecoveryContext {
            memory: None,
            cache: None,
            job: None,
            options: &options,
        },
    )?;
    assert!(previous.coverage.is_complete());
    previous.coverage.flow_cases_with_non_exhaustive_search = 1;
    previous
        .omissions
        .push("previous algorithm omitted 720 length checks".into());
    previous.coverage.omissions = u64::try_from(previous.omissions.len())?;
    old_case.add_node("previous_algorithm_marker", None, Vec::new(), json!({}))?;
    let previous_key = if version >= 32 {
        prior_three_format_key(&scope, &options, version)?
    } else {
        previous_recovery_key(&scope, &options, version)?
    };
    super::super::store_result(
        cache.lease(&previous_key)?,
        &old_case,
        &previous,
        &options,
        None,
    )?;

    let job = Job::new("recovery algorithm invalidation");
    let (mut current_case, _) = case_and_scope(b"4142", 37)?;
    let current = recover(
        &mut current_case,
        RecoveryCaseKind::Flow,
        &scope,
        &RecoveryContext {
            memory: None,
            cache: Some(&cache),
            job: Some(&job),
            options: &options,
        },
    )?;
    assert!(
        current.coverage.is_complete(),
        "stale partial recovery was replayed from v{version}"
    );
    assert_eq!(current.omissions.len(), 0);
    assert!(
        !current_case
            .nodes()
            .iter()
            .any(|node| node.kind == "previous_algorithm_marker")
    );
    assert_eq!(
        job.snapshot()?.counters.get(&Counter::CacheMisses),
        Some(&1)
    );
    // Invalidation changes the affected stage key instead of deleting other cached work
    assert!(
        cache
            .lookup(&previous_key, CacheReadPolicy::AllowPartial)?
            .is_some()
    );
    assert_eq!(
        cache.stats()?.entries,
        2,
        "recovery version {version}; cache fallback: {:?}",
        job.snapshot()?.cache_fallbacks
    );
    Ok(())
}

#[test]
fn cache_keys_require_a_strong_source_identity() -> Result<(), Box<dyn Error>> {
    let (_, mut scope) = case_and_scope(b"4142", 23)?;
    *scope
        .get_mut("source_id")
        .ok_or("fixture source is missing")? = Value::String(String::from("not-a-sha256-id"));

    assert!(recovery_key(RecoveryCaseKind::Flow, &scope, &RecoveryOptions::default()).is_err());
    Ok(())
}

#[test]
fn recovery_rejects_a_valid_digest_outside_the_case_sources() -> Result<(), Box<dyn Error>> {
    let (mut case, mut scope) = case_and_scope(b"4142", 29)?;
    *scope
        .get_mut("source_id")
        .ok_or("fixture source is missing")? =
        json!(format!("sha256:{}", sha256(b"different source")));
    let options = RecoveryOptions::default();

    assert!(
        recover(
            &mut case,
            RecoveryCaseKind::Flow,
            &scope,
            &RecoveryContext {
                memory: None,
                cache: None,
                job: None,
                options: &options,
            },
        )
        .is_err()
    );
    Ok(())
}
