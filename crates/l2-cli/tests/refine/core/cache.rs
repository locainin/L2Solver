use std::fs;

use l2_cli::arguments::RecoveryOptions;
use l2_workbench::{
    artifact::{
        AnalysisStatus, ArtifactAnalysis, ArtifactAnalysisOptions,
        analyze_artifacts_with_source_sha256,
    },
    job::{
        Counter, Job, MemoryBudget, Phase, PhaseState,
        cache::{Cache, SourceIdentity, StageKey, StageStatus},
    },
};
use serde_json::{Value, json};

use super::super::super::{analysis, analyzer_options};
use super::super::{
    RefinePolicy, TestResult, analyze_source_cached, loaded_source, manifest_entry,
    no_cache_options, prepare_input_set, read_manifest, run, run_with_job, string_field,
    structural_png, structural_zip,
};

#[test]
fn per_input_cache_versioning_limits_and_progress_counters() -> TestResult {
    // Ignores previous algorithm version and reuses current
    let dir = tempfile::tempdir()?;
    let cache = Cache::open_at(
        dir.path().join("cache"),
        dir.path().join("state"),
        16 * 1024 * 1024,
    )?;
    let bytes = structural_png()?;
    let source = loaded_source("source.bin", &bytes);
    let recovery = RecoveryOptions::default();
    let options = analyzer_options(&recovery, false, 4096, 8192);
    let digest = source.digest().ok_or("digest")?;
    let prev_key = StageKey::new(
        "file_artifact_analysis",
        1,
        format!(
            "l2_artifact_analyzer_v{}",
            analysis::REFINE_ANALYZER_ALGORITHM_VERSION - 1
        ),
        &json!({
            "schema_version": 1,
            "transform_proposal_format_version": l2_workbench::recovery::proposals::TRANSFORM_PROPOSAL_FORMAT_VERSION,
            "analyzer": options, "profile": "normal",
        }),
        &SourceIdentity::from_sha256(digest.to_owned())?,
        &[],
    )?;
    drop(
        cache
            .lease(&prev_key)?
            .commit(StageStatus::Complete, json!({}))?,
    );
    let job = Job::new("cache test");
    let memory = MemoryBudget::new(16 * 1024 * 1024);
    let (first, m1) =
        analyze_source_cached(&source, options, &recovery, Some(&cache), &job, &memory)?;
    let (second, m2) =
        analyze_source_cached(&source, options, &recovery, Some(&cache), &job, &memory)?;
    let snap = job.snapshot()?;
    assert_eq!(first, second);
    assert_eq!(second.artifacts.first().ok_or("artifact")?.bytes, bytes);
    assert_eq!(snap.counters.get(&Counter::CacheMisses), Some(&1));
    assert_eq!(snap.counters.get(&Counter::CacheHits), Some(&1));
    assert_eq!(snap.cache_fallbacks.records().len(), 0);
    drop((first, second, m1, m2));

    // Rejects cached receipts over work or expansion limits (strict fails, non-strict falls back)
    for invalid_work in [true, false] {
        let cdir = tempfile::tempdir()?;
        let c = Cache::open_at(
            cdir.path().join("cache"),
            cdir.path().join("state"),
            16 * 1024 * 1024,
        )?;
        let mut rec = RecoveryOptions::default();
        let mut report = analyze_artifacts_with_source_sha256(&bytes, digest, options)?;
        if invalid_work {
            report.work_bytes = options.limits.max_total_work_bytes + 1;
        } else {
            report.zip_expanded_work_bytes = options.limits.max_zip_expanded_bytes + 1;
        }
        write_cached_analysis(&c, digest, options, &report)?;
        rec.strict_cache = true;
        assert!(
            analyze_source_cached(
                &source,
                options,
                &rec,
                Some(&c),
                &Job::new("strict"),
                &memory
            )
            .is_err()
        );
        rec.strict_cache = false;
        let fb_job = Job::new("fallback");
        let (actual, _mem) =
            analyze_source_cached(&source, options, &rec, Some(&c), &fb_job, &memory)?;
        assert!(actual.work_bytes <= options.limits.max_total_work_bytes);
        assert!(actual.zip_expanded_work_bytes <= options.limits.max_zip_expanded_bytes);
        assert_ne!(fb_job.snapshot()?.cache_fallbacks.records().len(), 0);
    }
    Ok(())
}

#[test]
fn per_input_cache_hit_does_not_repeat_analysis_progress_counters() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cache = Cache::open_at(
        dir.path().join("cache"),
        dir.path().join("state"),
        16 * 1024 * 1024,
    )?;
    let bytes = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        structural_zip()?,
    )
    .into_bytes();
    let sources = [loaded_source("source.bin", &bytes)];
    let input_path = dir.path().join("source.bin");
    fs::write(&input_path, &bytes)?;
    let input_set = prepare_input_set(&input_path)?;
    let recovery = RecoveryOptions::default();
    let policy = RefinePolicy::new(&recovery, false)?;

    let run_pass = |label: &str| -> TestResult<l2_workbench::job::JobSnapshot> {
        let job = Job::new(label);
        job.start(Phase::Expansion, None)?;
        job.start(Phase::TransformDiscovery, Some(1))?;
        let _ = analysis::analyze_sources(
            &sources,
            &input_set,
            &policy,
            &recovery,
            Some(&cache),
            &job,
            &MemoryBudget::new(u64::MAX),
        )?;
        Ok(job.snapshot()?)
    };
    let first = run_pass("refine cold analysis")?;
    let second = run_pass("refine cached analysis")?;
    for counter in [
        Counter::CandidatesExamined,
        Counter::Transforms,
        Counter::ExpandedMembers,
        Counter::ValidatedArtifacts,
    ] {
        assert_eq!(
            second.counters.get(&counter).copied().unwrap_or_default(),
            0,
            "{counter:?}"
        );
        assert!(
            first.counters.get(&counter).copied().unwrap_or_default() > 0,
            "{counter:?}"
        );
    }
    assert_eq!(second.counters.get(&Counter::CacheHits), Some(&1));
    Ok(())
}

fn write_cached_analysis(
    cache: &Cache,
    digest: &str,
    options: ArtifactAnalysisOptions,
    report: &ArtifactAnalysis,
) -> TestResult {
    let key = StageKey::new(
        "file_artifact_analysis",
        1,
        format!(
            "l2_artifact_analyzer_v{}",
            analysis::REFINE_ANALYZER_ALGORITHM_VERSION
        ),
        &json!({
            "schema_version": 1,
            "transform_proposal_format_version": l2_workbench::recovery::proposals::TRANSFORM_PROPOSAL_FORMAT_VERSION,
            "analyzer": options, "profile": "normal",
        }),
        &SourceIdentity::from_sha256(digest.to_owned())?,
        &[],
    )?;
    let lease = cache.lease(&key)?;
    let lengths: Vec<_> = report.artifacts.iter().map(|i| i.bytes.len()).collect();
    fs::write(
        lease.directory().join("analysis.json"),
        serde_json::to_vec(&json!({
            "schema_version": 1, "artifact_lengths": lengths, "analysis": report,
        }))?,
    )?;
    for a in &report.artifacts {
        fs::write(
            lease
                .directory()
                .join(format!("artifact-{:08}.bin", a.index)),
            &a.bytes,
        )?;
    }
    let status = if report.status == AnalysisStatus::Partial {
        StageStatus::Partial
    } else {
        StageStatus::Complete
    };
    drop(lease.commit(
        status,
        json!({"schema_version": 1, "receipt": "analysis.json", "artifact_count": report.artifacts.len()}),
    )?);
    Ok(())
}

#[test]
fn result_directory_reuse_quiet_stale_versions_strict_mutation_and_refresh() -> TestResult {
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("source.bin");
    let out = dir.path().join("result.refined");
    fs::write(&input, structural_png()?)?;
    let mut opts = no_cache_options(input.clone(), out.clone());
    assert!(run(&opts, &mut Vec::new())?);

    // Matching reuse skips transform discovery
    let job = Job::new("reuse");
    let mut second_out = Vec::new();
    assert!(run_with_job(&opts, &mut second_out, &job)?);
    let snap = job.snapshot()?;
    assert!(String::from_utf8(second_out)?.contains("Reused existing refined result"));
    assert_eq!(snap.counters.get(&Counter::CacheHits), Some(&1));
    assert_eq!(
        snap.phase(Phase::TransformDiscovery).map(|p| p.state),
        Some(PhaseState::Skipped)
    );

    // Quiet mode suppresses fresh and reused output
    let q_out = dir.path().join("quiet.refined");
    let mut q_opts = no_cache_options(input, q_out);
    q_opts.recovery.quiet = true;
    let (mut fresh, mut reused) = (Vec::new(), Vec::new());
    assert!(run(&q_opts, &mut fresh)? && run(&q_opts, &mut reused)?);
    assert_eq!((fresh.len(), reused.len()), (0, 0));

    // Reject publications and analyzer data from the preceding versions
    let manifest_path = out.join("manifest.json");
    let orig_manifest = fs::read(&manifest_path)?;
    for (pointer, stale) in [
        ("/l2solver_result/identity/algorithm_version", json!(17)),
        (
            "/l2solver_result/identity/settings/analyzer_algorithm_version",
            json!(15),
        ),
    ] {
        let mut m: Value = serde_json::from_slice(&orig_manifest)?;
        *m.pointer_mut(pointer).ok_or("pointer")? = stale;
        fs::write(&manifest_path, serde_json::to_vec(&m)?)?;
        let err = run(&opts, &mut Vec::new()).err().ok_or("stale reused")?;
        assert!(
            err.to_string()
                .contains("result policy or algorithm version differs")
        );
    }
    fs::write(&manifest_path, orig_manifest)?;

    // Strict reuse rejects mutated artifact bytes
    let manifest = read_manifest(&out)?;
    let artifact_path = out.join(string_field(
        manifest_entry(&manifest, "artifacts", 0)?,
        "file",
    )?);
    let mut mutated = fs::read(&artifact_path)?;
    *mutated.first_mut().ok_or("empty")? ^= 0xff;
    fs::write(&artifact_path, &mutated)?;
    opts.recovery.strict_cache = true;
    let err = run(&opts, &mut Vec::new())
        .err()
        .ok_or("mutated accepted")?;
    assert!(
        err.to_string()
            .contains("result output changed after publication")
    );
    assert_eq!(fs::read(&artifact_path)?, mutated);

    // Refresh replaces owned result with updated source bytes
    let second_source = b"changed but unsupported source";
    fs::write(&opts.input, second_source)?;
    opts.recovery.strict_cache = false;
    assert!(run(&opts, &mut Vec::new()).is_err());
    opts.recovery.refresh = true;
    assert!(!run(&opts, &mut Vec::new())?);
    let refreshed = read_manifest(&out)?;
    assert_eq!(
        string_field(manifest_entry(&refreshed, "sources", 0)?, "sha256")?,
        l2_workbench::sha256(second_source)
    );
    assert_eq!(
        refreshed.get("complete").and_then(Value::as_bool),
        Some(false)
    );
    Ok(())
}
