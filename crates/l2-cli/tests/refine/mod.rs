use std::{
    error::Error,
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use l2_cli::arguments::{RecoveryOptions, RecoveryProfile, RefineOptions};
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

use super::input::SourceData;
use super::policy::RefinePolicy;
use super::{
    LoadedSource, analyze_source_cached, analyzer_options, default_output_path, prepare_input_set,
    read_sources, result_identity, run_with_job,
};

mod early_reuse;
mod large_formats;
mod memory;
mod publication_memory;
mod range_analysis;
mod range_archive_provenance;
mod range_members;
mod read_budget;
mod streaming;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn run(options: &RefineOptions, output: &mut impl Write) -> Result<bool, Box<dyn Error>> {
    let job = Job::new("refine test");
    run_with_job(options, output, &job)
}

pub(super) fn no_cache_options(input: PathBuf, output: PathBuf) -> RefineOptions {
    RefineOptions {
        input,
        output: Some(output),
        dry_run: false,
        salvage: false,
        recovery: RecoveryOptions {
            no_cache: true,
            ..RecoveryOptions::default()
        },
    }
}

pub(super) fn read_manifest(output: &Path) -> TestResult<Value> {
    Ok(serde_json::from_slice(&fs::read(
        output.join("manifest.json"),
    )?)?)
}

pub(super) fn manifest_artifacts(manifest: &Value) -> TestResult<&[Value]> {
    manifest
        .get("artifacts")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| "artifacts missing".into())
}

pub(super) fn source_omissions(manifest: &Value) -> TestResult<&[Value]> {
    manifest
        .pointer("/sources/0/omissions")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| "source omissions missing".into())
}

pub(super) fn file_sha256(path: &Path) -> TestResult<String> {
    serde_json::to_value(SourceIdentity::sha256_file(path)?)?
        .get("value")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "file digest missing".into())
}

#[cfg(target_os = "linux")]
pub(super) fn reexec_if_parent(marker: &str, test_name: &str) -> TestResult<bool> {
    if std::env::var_os(marker).is_some() {
        return Ok(false);
    }
    let output = std::process::Command::new(std::env::current_exe()?)
        .args([test_name, "--exact"])
        .env(marker, "1")
        .output()?;
    assert!(
        output.status.success(),
        "child failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(true)
}

fn manifest_entry<'a>(
    manifest: &'a Value,
    array_name: &str,
    index: usize,
) -> TestResult<&'a Value> {
    manifest
        .get(array_name)
        .and_then(Value::as_array)
        .and_then(|entries| entries.get(index))
        .ok_or_else(|| format!("manifest {array_name} entry {index} is missing").into())
}

pub(super) fn string_field<'a>(value: &'a Value, field: &str) -> TestResult<&'a str> {
    value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("manifest field {field} is missing or not a string").into())
}

#[test]
fn manifest_input_filtering_and_traversal_rejection() -> TestResult {
    let dir = tempfile::tempdir()?;
    let artifact = b"listed bytes";
    fs::write(dir.path().join("object.bin"), artifact)?;
    fs::write(dir.path().join("summary.txt"), b"not an artifact")?;
    fs::write(dir.path().join("stray.bin"), b"also not an artifact")?;
    fs::write(
        dir.path().join("manifest.json"),
        serde_json::to_vec(
            &json!({"schema_version": 1, "artifacts": [{"file": "object.bin", "byte_length": artifact.len(), "nodes": []}]}),
        )?,
    )?;
    let sources = read_sources(
        &prepare_input_set(dir.path())?,
        1024,
        1024,
        &Job::new("test"),
    )?;
    let source = sources.first().ok_or("listed source missing")?;
    assert_eq!(
        (sources.len(), source.label.as_str(), source.bytes()),
        (1, "object.bin", Some(artifact.as_slice()))
    );

    let bad_dir = tempfile::tempdir()?;
    fs::write(
        bad_dir.path().join("manifest.json"),
        serde_json::to_vec(
            &json!({"schema_version": 1, "artifacts": [{"file": "../outside.bin", "byte_length": 1}]}),
        )?,
    )?;
    assert!(
        prepare_input_set(bad_dir.path())
            .err()
            .ok_or("traversal accepted")?
            .to_string()
            .contains("unsafe file name")
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn standalone_and_manifest_symlink_inputs_are_rejected() -> TestResult {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir()?;
    let target = dir.path().join("target.bin");
    let link = dir.path().join("input.bin");
    fs::write(&target, b"source")?;
    symlink(&target, &link)?;
    assert!(prepare_input_set(&link).is_err());

    let mdir = tempfile::tempdir()?;
    symlink(&target, mdir.path().join("listed.bin"))?;
    fs::write(
        mdir.path().join("manifest.json"),
        serde_json::to_vec(
            &json!({"schema_version": 1, "artifacts": [{"file": "listed.bin", "byte_length": 6}]}),
        )?,
    )?;
    assert!(prepare_input_set(mdir.path()).is_err());
    Ok(())
}

#[test]
fn dry_run_and_fresh_result_directory_behavior() -> TestResult {
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("source.bin");
    let png = structural_png()?;
    fs::write(&input, &png)?;

    // Dry run writes nothing
    let dry_out = dir.path().join("dry.refined");
    let mut dry_opts = no_cache_options(input.clone(), dry_out.clone());
    dry_opts.dry_run = true;
    dry_opts.recovery.no_cache = false;
    let mut stdout = Vec::new();
    assert!(run(&dry_opts, &mut stdout)?);
    assert!(!dry_out.exists());
    assert!(String::from_utf8(stdout)?.contains("Dry run: no files were written"));

    // Real run writes artifact, summary, and manifest
    let out = dir.path().join("result.refined");
    assert!(run(&no_cache_options(input, out.clone()), &mut Vec::new())?);
    let manifest = read_manifest(&out)?;
    let artifact = manifest_entry(&manifest, "artifacts", 0)?;
    assert_eq!(fs::read(out.join(string_field(artifact, "file")?))?, png);
    assert!(out.join("summary.txt").is_file());
    assert_eq!(
        string_field(artifact, "sha256")?,
        l2_workbench::sha256(&png)
    );
    assert_eq!(
        artifact
            .pointer("/origins/0/origin/kind")
            .and_then(Value::as_str),
        Some("source")
    );
    Ok(())
}

#[test]
fn refined_png_and_zip_reuse_analyzer_validation_for_names_and_export_provenance() -> TestResult {
    let dir = tempfile::tempdir()?;
    for (label, bytes, ext, format) in [
        ("image", structural_png()?, "png", "png_structure"),
        ("archive", structural_zip()?, "zip", "zip_structure"),
    ] {
        let input = dir.path().join(format!("{label}.bin"));
        let out = dir.path().join(format!("{label}.refined"));
        fs::write(&input, &bytes)?;
        assert!(run(&no_cache_options(input, out.clone()), &mut Vec::new())?);
        let manifest = read_manifest(&out)?;
        assert_eq!(
            manifest.get("schema_version").and_then(Value::as_u64),
            Some(1)
        );
        let digest = l2_workbench::sha256(&bytes);
        let published = manifest_artifacts(&manifest)?
            .iter()
            .find(|r| r.get("sha256").and_then(Value::as_str) == Some(digest.as_str()))
            .ok_or("validated input not published")?;
        let file = string_field(published, "file")?;
        assert!(
            file.ends_with(&format!(".{ext}")),
            "unexpected file name {file}"
        );
        let node = published
            .pointer("/nodes/0")
            .ok_or("node provenance missing")?;
        assert_eq!(
            node.get("structural_validation_status")
                .and_then(Value::as_str),
            Some("validated")
        );
        assert_eq!(
            node.get("structural_validation_format")
                .and_then(Value::as_str),
            Some(format)
        );
        assert_eq!(
            node.get("validated_as").and_then(Value::as_str),
            Some(format)
        );

        let reloaded = read_sources(&prepare_input_set(&out)?, 1024, 1024, &Job::new("reinput"))?;
        assert!(reloaded.iter().any(|s| s.bytes() == Some(bytes.as_slice())));
    }
    Ok(())
}

#[test]
fn partial_region_and_unsupported_inputs_report_reasons() -> TestResult {
    let dir = tempfile::tempdir()?;

    // Partial region search
    let partial_in = dir.path().join("partial.bin");
    let partial_out = dir.path().join("partial.refined");
    fs::write(&partial_in, b"x|".repeat(100))?;
    assert!(!run(
        &no_cache_options(partial_in, partial_out.clone()),
        &mut Vec::new()
    )?);
    let manifest = read_manifest(&partial_out)?;
    let source = manifest_entry(&manifest, "sources", 0)?;
    assert_eq!(string_field(source, "status")?, "partial");
    assert_eq!(
        source
            .get("omissions")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(0)
    );
    let reason = string_field(source, "reason")?;
    assert!(
        reason.contains("region"),
        "unexpected partial reason: {reason}"
    );
    assert!(fs::read_to_string(partial_out.join("summary.txt"))?.contains(reason));

    // Unsupported input preserved and marked incomplete
    let unk_in = dir.path().join("unknown.bin");
    let unk_out = dir.path().join("unknown.refined");
    let bytes = b"arbitrary bytes without supported structure";
    fs::write(&unk_in, bytes)?;
    assert!(!run(
        &no_cache_options(unk_in, unk_out.clone()),
        &mut Vec::new()
    )?);
    let manifest = read_manifest(&unk_out)?;
    let artifact = manifest_entry(&manifest, "artifacts", 0)?;
    assert_eq!(
        fs::read(unk_out.join(string_field(artifact, "file")?))?,
        bytes
    );
    assert_eq!(
        manifest.get("complete").and_then(Value::as_bool),
        Some(false)
    );
    let source = manifest_entry(&manifest, "sources", 0)?;
    assert_eq!(string_field(source, "status")?, "unsupported");
    assert!(string_field(source, "reason")?.contains("no supported"));
    Ok(())
}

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
            super::analysis::REFINE_ANALYZER_ALGORITHM_VERSION - 1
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
        let _ = super::analysis::analyze_sources(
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
            super::analysis::REFINE_ANALYZER_ALGORITHM_VERSION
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
    drop(lease.commit(status, json!({"schema_version": 1, "receipt": "analysis.json", "artifact_count": report.artifacts.len()}))?);
    Ok(())
}

#[test]
fn default_destination_and_result_identity_rules() -> TestResult {
    assert_eq!(
        default_output_path(Path::new("capture.pcapng")),
        PathBuf::from("capture.pcapng.refined")
    );

    let (first, second) = (b"first source", b"second source");
    let sources = [
        loaded_source("private-first-label", first),
        loaded_source("private-second-label", second),
    ];
    let recovery = RecoveryOptions::default();
    let policy = RefinePolicy::new(&recovery, false)?;
    let identity = result_identity(&sources, &recovery, &policy)?;
    assert_eq!(identity.algorithm_version, 17);
    assert_eq!(
        identity.settings.get("analyzer_algorithm_version"),
        Some(&json!(15))
    );
    assert_eq!(
        identity.settings.get("analysis_receipt_schema_version"),
        Some(&json!(1))
    );
    assert_eq!(
        identity.settings.get("transform_proposal_format_version"),
        Some(&json!(
            l2_workbench::recovery::proposals::TRANSFORM_PROPOSAL_FORMAT_VERSION
        ))
    );
    assert_eq!(
        identity,
        result_identity(
            &[
                loaded_source("renamed-first", first),
                loaded_source("renamed-second", second)
            ],
            &recovery,
            &policy
        )?
    );
    assert_ne!(
        identity.source,
        result_identity(
            &[
                loaded_source("private-second-label", second),
                loaded_source("private-first-label", first)
            ],
            &recovery,
            &policy
        )?
        .source
    );
    assert_ne!(
        identity.settings,
        result_identity(&sources, &recovery, &RefinePolicy::new(&recovery, true)?)?.settings
    );

    let mut fast = recovery;
    fast.profile = RecoveryProfile::Fast;
    assert_ne!(
        identity.settings,
        result_identity(&sources, &fast, &RefinePolicy::new(&fast, false)?)?.settings
    );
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

    // Stale publication (v11) & analyzer (v14) versions rejected
    let manifest_path = out.join("manifest.json");
    let orig_manifest = fs::read(&manifest_path)?;
    for (pointer, stale) in [
        ("/l2solver_result/identity/algorithm_version", json!(11)),
        (
            "/l2solver_result/identity/settings/analyzer_algorithm_version",
            json!(14),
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

#[test]
fn unrelated_result_path_is_rejected_before_input_admission() -> TestResult {
    let dir = tempfile::tempdir()?;
    let output_file = dir.path().join("occupied.refined");
    fs::write(&output_file, b"user file")?;
    let options = RefineOptions {
        input: dir.path().join("missing-input.bin"),
        output: Some(output_file.clone()),
        dry_run: false,
        salvage: false,
        recovery: RecoveryOptions::default(),
    };
    let job = Job::new("preflight");
    let err = run_with_job(&options, &mut Vec::new(), &job)
        .err()
        .ok_or("accepted file")?;
    assert!(err.to_string().contains("not a real directory"));
    assert_eq!(
        job.snapshot()?.phase(Phase::Ingestion).map(|p| p.state),
        Some(PhaseState::Pending)
    );
    assert_eq!(fs::read(output_file)?, b"user file");
    Ok(())
}

pub(super) fn structural_png() -> TestResult<Vec<u8>> {
    let mut bytes = l2_workbench::artifact::PNG_SIGNATURE.to_vec();
    let mut header = [0_u8; 13];
    header[..4].copy_from_slice(&1_u32.to_be_bytes());
    header[4..8].copy_from_slice(&1_u32.to_be_bytes());
    header[8..].copy_from_slice(&[8, 2, 0, 0, 0]);
    append_png_chunk(&mut bytes, *b"IHDR", &header)?;
    append_png_chunk(&mut bytes, *b"IEND", &[])?;
    Ok(bytes)
}

pub(super) fn structural_zip() -> TestResult<Vec<u8>> {
    let mut archive = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    archive.start_file(
        "member.bin",
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored),
    )?;
    archive.write_all(b"member payload")?;
    Ok(archive.finish()?.into_inner())
}

fn loaded_source(label: &str, bytes: &[u8]) -> LoadedSource {
    LoadedSource {
        label: label.to_owned(),
        data: SourceData::Memory {
            bytes: bytes.to_vec(),
            sha256: l2_workbench::sha256(bytes),
            _memory: None,
        },
    }
}

fn append_png_chunk(bytes: &mut Vec<u8>, kind: [u8; 4], payload: &[u8]) -> TestResult {
    bytes.extend_from_slice(&u32::try_from(payload.len())?.to_be_bytes());
    bytes.extend_from_slice(&kind);
    bytes.extend_from_slice(payload);
    bytes.extend_from_slice(&crc32fast::hash(&[kind.as_slice(), payload].concat()).to_be_bytes());
    Ok(())
}
