//! Persistent cache lookup, validation, and commit for in-memory source analysis

use super::super::{input::LoadedSource, invalid_input};
use super::{
    CACHE_ANALYSIS_SCHEMA_VERSION, MAX_CACHE_RECEIPT_BYTES, REFINE_ANALYZER_ALGORITHM_VERSION,
    record_analysis_work,
};
use crate::arguments::{RecoveryOptions, RecoveryProfile};
use l2_workbench::{
    artifact::{
        AnalysisStatus, ArtifactAnalysis, ArtifactAnalysisOptions, ArtifactOrigin,
        analyze_artifacts_with_memory,
    },
    job::{
        CacheFallbackKind, CacheStage, Counter, Job, MemoryBudget, MemoryClass, MemoryLease,
        cache::{Cache, CacheEntry, CacheReadPolicy, Lease, SourceIdentity, StageKey, StageStatus},
    },
    recovery::proposals::TRANSFORM_PROPOSAL_FORMAT_VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    error::Error,
    fs::File,
    io::{self, BufWriter, Write},
};

pub(in crate::refine) fn analyze_source_cached(
    source: &LoadedSource,
    options: ArtifactAnalysisOptions,
    recovery: &RecoveryOptions,
    cache: Option<&Cache>,
    job: &Job,
    memory: &MemoryBudget,
) -> Result<(ArtifactAnalysis, MemoryLease), Box<dyn Error>> {
    let bytes = source.bytes().ok_or_else(|| {
        invalid_input("file-backed source cannot use the in-memory analysis cache")
    })?;
    let digest = source
        .digest()
        .ok_or_else(|| invalid_input("memory source digest is missing"))?;
    let mut report_memory = memory.try_reserve(MemoryClass::Executor, 0)?;
    let Some(cache) = cache else {
        let report =
            analyze_artifacts_with_memory(bytes, Some(digest), options, &mut report_memory)?;
        record_analysis_work(job, &report)?;
        return Ok((report, report_memory));
    };

    let key = analysis_cache_key(digest, options, recovery.profile)?;
    let fallback = |kind, detail, error| check_cache_fallback(recovery, job, kind, detail, error);
    if !recovery.refresh {
        match cache.lookup(&key, CacheReadPolicy::AllowPartial) {
            Ok(Some(entry)) => {
                match load_cached_analysis(&entry, source, options, memory, &mut report_memory) {
                    Ok(report) => {
                        job.increment(Counter::CacheHits, 1)?;
                        return Ok((report, report_memory));
                    }
                    Err(error) => {
                        fallback(
                            CacheFallbackKind::InvalidEntry,
                            "cached file analysis was rejected",
                            error,
                        )?;
                        // The rejected receipt and every partially restored blob are gone
                        report_memory.try_resize(0)?;
                    }
                }
            }
            Ok(None) => {}
            Err(error) => fallback(
                CacheFallbackKind::LookupFailed,
                "file analysis cache lookup failed",
                error.into(),
            )?,
        }
    }
    job.increment(Counter::CacheMisses, 1)?;

    let lease = match cache.lease(&key) {
        Ok(lease) => Some(lease),
        Err(error) => {
            fallback(
                CacheFallbackKind::LeaseUnavailable,
                "file analysis cache write lease unavailable",
                error.into(),
            )?;
            None
        }
    };

    let report = analyze_artifacts_with_memory(bytes, Some(digest), options, &mut report_memory)?;
    record_analysis_work(job, &report)?;
    if let Some(lease) = lease
        && let Err(error) = store_cached_analysis(lease, &report, memory)
    {
        fallback(
            CacheFallbackKind::CommitFailed,
            "file analysis cache commit failed",
            error,
        )?;
    }
    Ok((report, report_memory))
}

fn analysis_cache_key(
    digest: &str,
    options: ArtifactAnalysisOptions,
    profile: RecoveryProfile,
) -> Result<StageKey, Box<dyn Error>> {
    let identity = SourceIdentity::from_sha256(digest.to_owned())?;
    let policy = json!({
        "schema_version": CACHE_ANALYSIS_SCHEMA_VERSION,
        "transform_proposal_format_version": TRANSFORM_PROPOSAL_FORMAT_VERSION,
        "analyzer": options,
        "profile": recovery_profile_name(profile),
    });
    Ok(StageKey::new(
        "file_artifact_analysis",
        CACHE_ANALYSIS_SCHEMA_VERSION,
        format!("l2_artifact_analyzer_v{REFINE_ANALYZER_ALGORITHM_VERSION}"),
        &policy,
        &identity,
        &[],
    )?)
}

pub(in crate::refine) const fn recovery_profile_name(profile: RecoveryProfile) -> &'static str {
    match profile {
        RecoveryProfile::Fast => "fast",
        RecoveryProfile::Normal => "normal",
        RecoveryProfile::Deep => "deep",
    }
}

fn check_cache_fallback(
    recovery: &RecoveryOptions,
    job: &Job,
    kind: CacheFallbackKind,
    detail: &str,
    error: Box<dyn Error>,
) -> Result<(), Box<dyn Error>> {
    if recovery.strict_cache || crate::memory_error::find(error.as_ref()).is_some() {
        return Err(error);
    }
    job.record_cache_fallback(CacheStage::ArtifactAnalysis, kind, format_args!("{detail}"))?;
    Ok(())
}

const fn stage_status(status: AnalysisStatus) -> StageStatus {
    if matches!(status, AnalysisStatus::Partial) {
        StageStatus::Partial
    } else {
        StageStatus::Complete
    }
}

#[derive(Serialize)]
struct CacheAnalysisReceiptRef<'a> {
    schema_version: u32,
    artifact_lengths: Vec<usize>,
    analysis: &'a ArtifactAnalysis,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheAnalysisReceipt {
    schema_version: u32,
    artifact_lengths: Vec<usize>,
    analysis: ArtifactAnalysis,
}

fn store_cached_analysis(
    lease: Lease,
    report: &ArtifactAnalysis,
    memory: &MemoryBudget,
) -> Result<(), Box<dyn Error>> {
    let directory = lease.directory();
    let _scratch = memory.try_reserve(MemoryClass::Executor, 4096)?;
    let mut lengths_memory = memory.try_reserve(MemoryClass::Executor, 0)?;
    let mut artifact_lengths = Vec::new();
    super::super::analysis_memory::grow_vec_exact(
        &mut artifact_lengths,
        &mut lengths_memory,
        report.artifacts.len(),
    )?;
    artifact_lengths.extend(report.artifacts.iter().map(|artifact| artifact.bytes.len()));
    let receipt = CacheAnalysisReceiptRef {
        schema_version: CACHE_ANALYSIS_SCHEMA_VERSION,
        artifact_lengths,
        analysis: report,
    };
    let receipt_file = File::options()
        .write(true)
        .create_new(true)
        .open(directory.join("analysis.json"))?;
    let mut receipt_writer = BufWriter::new(receipt_file);
    serde_json::to_writer(&mut receipt_writer, &receipt)?;
    receipt_writer.write_all(b"\n")?;
    receipt_writer.flush()?;
    receipt_writer.into_inner()?.sync_all()?;

    for artifact in &report.artifacts {
        let mut file = File::options()
            .write(true)
            .create_new(true)
            .open(directory.join(cache_artifact_file_name(artifact.index)))?;
        file.write_all(&artifact.bytes)?;
        file.sync_all()?;
    }
    File::open(directory)?.sync_all()?;

    let status = stage_status(report.status);
    let metadata = json!({
        "schema_version": CACHE_ANALYSIS_SCHEMA_VERSION,
        "receipt": "analysis.json",
        "artifact_count": report.artifacts.len(),
    });
    drop(lease.commit(status, metadata)?);
    Ok(())
}

fn load_cached_analysis(
    entry: &CacheEntry,
    source: &LoadedSource,
    options: ArtifactAnalysisOptions,
    memory: &MemoryBudget,
    report_memory: &mut MemoryLease,
) -> Result<ArtifactAnalysis, Box<dyn Error>> {
    let receipt = read_cache_receipt(entry, source, options, memory, report_memory)?;
    let mut report = receipt.analysis;
    restore_cached_artifact_bytes(
        entry,
        &mut report,
        receipt.artifact_lengths,
        options.limits.max_total_output_bytes,
        report_memory,
    )?;
    validate_cached_lineage(&report)?;
    validate_cached_source_artifact(&report, source)?;
    Ok(report)
}

fn read_cache_receipt(
    entry: &CacheEntry,
    source: &LoadedSource,
    options: ArtifactAnalysisOptions,
    memory: &MemoryBudget,
    report_memory: &mut MemoryLease,
) -> Result<CacheAnalysisReceipt, Box<dyn Error>> {
    let metadata = entry.metadata();
    if metadata
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
        != Some(u64::from(CACHE_ANALYSIS_SCHEMA_VERSION))
        || metadata.get("receipt").and_then(serde_json::Value::as_str) != Some("analysis.json")
    {
        return Err(invalid_cache_entry(
            "file analysis cache metadata is invalid",
        ));
    }

    let receipt_path = entry.directory().join("analysis.json");
    let before = report_memory.bytes();
    // Receipt integrity is validated by parsing and content checks; avoid a discarded SHA-256 pass
    let receipt_bytes = super::super::input::read_snapshot_bytes_with_memory(
        crate::input::regular_no_follow(&receipt_path)?,
        MAX_CACHE_RECEIPT_BYTES,
        None,
        report_memory,
    )?;
    let read_charge = report_memory.bytes() - before;
    let admission = l2_workbench::job::admit_json(&receipt_bytes, memory, MemoryClass::Executor)?;
    let receipt: CacheAnalysisReceipt = serde_json::from_slice(&receipt_bytes)?;
    let retained = admission.into_retained();
    if let Err(retained) = report_memory.try_absorb(retained) {
        drop(receipt);
        drop(retained);
        return Err("cache JSON memory scope differs from its report".into());
    }
    drop(receipt_bytes);
    let remaining = report_memory
        .bytes()
        .checked_sub(read_charge)
        .ok_or("cache receipt memory charge is inconsistent")?;
    report_memory.try_resize(remaining)?;
    if receipt.schema_version != CACHE_ANALYSIS_SCHEMA_VERSION
        || metadata
            .get("artifact_count")
            .and_then(serde_json::Value::as_u64)
            != Some(u64::try_from(receipt.analysis.artifacts.len())?)
        || receipt.artifact_lengths.len() != receipt.analysis.artifacts.len()
        || Some(receipt.analysis.source_sha256.as_str()) != source.digest()
        || receipt.analysis.source_length != source.length()
        || receipt.analysis.artifacts.len() > options.limits.max_artifacts
        || receipt.analysis.work_bytes > options.limits.max_total_work_bytes
        || receipt.analysis.zip_expanded_work_bytes > options.limits.max_zip_expanded_bytes
    {
        return Err(invalid_cache_entry(
            "file analysis cache receipt is inconsistent",
        ));
    }

    if entry.status() != stage_status(receipt.analysis.status) {
        return Err(invalid_cache_entry(
            "file analysis cache status is inconsistent",
        ));
    }
    Ok(receipt)
}

fn restore_cached_artifact_bytes(
    entry: &CacheEntry,
    report: &mut ArtifactAnalysis,
    artifact_lengths: Vec<usize>,
    total_limit: usize,
    report_memory: &mut MemoryLease,
) -> Result<(), Box<dyn Error>> {
    let mut output_bytes = 0_usize;
    for (index, (artifact, expected_length)) in report
        .artifacts
        .iter_mut()
        .zip(artifact_lengths)
        .enumerate()
    {
        if artifact.index != index {
            return Err(invalid_cache_entry(
                "file analysis artifact order is invalid",
            ));
        }
        let next_total = output_bytes
            .checked_add(expected_length)
            .ok_or_else(|| invalid_cache_entry("file analysis artifact byte total overflows"))?;
        if next_total > total_limit {
            return Err(invalid_cache_entry(
                "file analysis artifacts exceed their byte limit",
            ));
        }
        let artifact_path = entry
            .directory()
            .join(cache_artifact_file_name(artifact.index));
        let before = report_memory.bytes();
        let (bytes, digest) = super::super::input::read_snapshot_with_memory(
            crate::input::regular_no_follow(&artifact_path)?,
            expected_length,
            Some(expected_length),
            None,
            report_memory,
        )?;
        if digest != artifact.sha256 {
            return Err(invalid_cache_entry(
                "file analysis artifact hash is invalid",
            ));
        }
        let retained = before
            .checked_add(u64::try_from(bytes.capacity())?)
            .ok_or("cached artifact memory overflows")?;
        drop(digest);
        report_memory.try_resize(retained)?;
        artifact.bytes = bytes;
        output_bytes = next_total;
    }
    Ok(())
}

pub(super) fn validate_cached_source_artifact(
    report: &ArtifactAnalysis,
    source: &LoadedSource,
) -> Result<(), Box<dyn Error>> {
    for artifact in &report.artifacts {
        if artifact
            .origins
            .iter()
            .any(|origin| matches!(origin, ArtifactOrigin::Source))
            && source.bytes() != Some(artifact.bytes.as_slice())
        {
            return Err(invalid_cache_entry(
                "cached source artifact bytes do not match the input",
            ));
        }
    }
    Ok(())
}

fn validate_cached_lineage(report: &ArtifactAnalysis) -> Result<(), Box<dyn Error>> {
    for artifact in &report.artifacts {
        for origin in &artifact.origins {
            let (parent_index, range) = match origin {
                ArtifactOrigin::Source => continue,
                ArtifactOrigin::SourceRange { .. } | ArtifactOrigin::SourceArchiveMember { .. } => {
                    return Err(invalid_cache_entry(
                        "cached source-range reports are unsupported",
                    ));
                }
                ArtifactOrigin::EmbeddedObject {
                    parent_index,
                    range,
                    ..
                }
                | ArtifactOrigin::Transformation {
                    parent_index,
                    input_range: range,
                    ..
                } => (*parent_index, *range),
                ArtifactOrigin::ArchiveMember {
                    parent_index,
                    archive_range,
                    ..
                } => (*parent_index, *archive_range),
            };
            let parent = report
                .artifacts
                .get(parent_index)
                .ok_or_else(|| invalid_cache_entry("cached artifact parent is missing"))?;
            let end = range
                .offset
                .checked_add(range.length)
                .ok_or_else(|| invalid_cache_entry("cached artifact source range overflows"))?;
            if end > parent.bytes.len() {
                return Err(invalid_cache_entry(
                    "cached artifact source range is invalid",
                ));
            }
        }
    }
    Ok(())
}

fn cache_artifact_file_name(index: usize) -> String {
    format!("artifact-{index:08}.bin")
}

fn invalid_cache_entry(message: &'static str) -> Box<dyn Error> {
    io::Error::new(io::ErrorKind::InvalidData, message).into()
}
