//! Export execution entrypoints, staging validation, and publication orchestration

use super::{
    artifact_collection::{ArtifactCollection, ArtifactLimits},
    collection::collect_export,
    coverage::{
        ExportCompletion, ExportCompletionInputs, discovery_coverage, export_completion,
        tshark_is_complete,
    },
    evidence,
    limitations::write_limitations,
    manifest::write_manifest,
    recovery_cache::RecoveryContext,
    session,
    summary::{Summary, write_summary},
    tshark_objects,
};
use crate::{
    arguments::ExportOptions,
    publish,
    result_directory::{ResultDirectory, ResultKind},
};
use l2_workbench::job::{
    Counter, Job, MemoryBudget, Phase, PhaseOutcome, RecoveryPublicationSample,
    RecoveryPublicationSourceBasis,
};
use std::{
    cell::Cell,
    collections::HashSet,
    error::Error,
    ffi::OsString,
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
};

#[cfg(test)]
thread_local! {
    pub(super) static COHORT_ARTIFACT_LOOKUP_BUILDS: Cell<usize> = const { Cell::new(0) };
}

/// Read the complete capture, analyze every indexed flow, and publish one artifact collection
///
/// # Errors
/// Returns capture, analysis, storage, or publication failures
pub fn run_with_job(
    options: &ExportOptions,
    output: &mut impl Write,
    job: &Job,
    workspace: Option<&super::Workspace>,
) -> Result<bool, Box<dyn Error>> {
    let Some(workspace) = workspace else {
        return extract(options, output, job, None);
    };
    let identity = session::identity(options, job)?;
    workspace.begin(options, &identity)?;
    let result = extract(options, output, job, Some((&identity, workspace)));
    let status = workspace.finish(job, options, &result);
    crate::recovery_job::retain_cleanup_error(result, status, "workspace status")
}

fn extract(
    options: &ExportOptions,
    output: &mut impl Write,
    job: &Job,
    saved: Option<(&crate::result_directory::ResultIdentity, &super::Workspace)>,
) -> Result<bool, Box<dyn Error>> {
    let destination = destination(options)?;
    let directory = ResultDirectory::inspect(&destination, ResultKind::Extract, job)?;
    if options.capture == Path::new("-") {
        return run_standard_input(options, output, job, &destination);
    }
    let identity = match saved {
        Some((identity, _)) => identity.clone(),
        None => session::identity(options, job)?,
    };
    if !options.recovery.refresh
        && let Some(reused) = directory.reuse(
            &identity,
            Some(&options.capture),
            options.recovery.strict_cache,
            job,
        )?
        // Verify the old publication first. Retrying an incomplete workspace
        // keeps completed stages and the last known good package until commit
        && (reused.complete
            || !options.resume
            || (!reused.memory_limited && options.execution_memory_limit.is_none()))
    {
        job.increment(Counter::CacheHits, 1)?;
        if !options.recovery.quiet {
            writeln!(
                output,
                "Reused {} artifacts in {}{}",
                reused.artifact_count,
                destination.display().to_string().escape_debug(),
                if reused.complete {
                    ""
                } else if saved.is_some() {
                    " (partial, no new analysis performed). Supply --execution-memory-limit on resume to retry. See summary.txt for details"
                } else {
                    " (partial, no new analysis performed). Use --refresh to retry. See summary.txt for details"
                }
            )?;
        }
        return Ok(reused.complete);
    }
    let memory = job
        .memory_budget()
        .cloned()
        .unwrap_or_else(|| MemoryBudget::new(options.working_memory()));
    let cache = prepare_cache(&identity, options, job, &memory)?;
    let result = (|| {
        job.set_current(Phase::Preparation, "input and output policies accepted")?;
        job.check_cancelled()?;
        job.finish(Phase::Preparation, PhaseOutcome::Completed)?;
        let context = RecoveryContext {
            memory: Some(&memory),
            cache: cache.cache(),
            job: Some(job),
            options: &options.recovery,
        };
        directory.publish_with_receipt(
            &identity,
            job,
            |staging| {
                let limits = ArtifactLimits::file_extraction();
                let result = build_export(staging, options, limits, &context, None)?;
                session::check_source_unchanged(options, &identity, job)?;
                Ok(result)
            },
            |path, (_, completion)| {
                if let Some((_, workspace)) = saved {
                    workspace.stage(path, completion.complete)?;
                }
                Ok(())
            },
        )
    })();
    if let Ok((_, Some(retained))) = &result {
        crate::publication_transition::retained_notice(retained, options.recovery.progress);
    }
    let ((count, completion), _) = cache.finish(result, job)?;
    print_completion(output, options, &destination, count, &completion)?;
    Ok(completion.complete)
}

fn prepare_cache(
    identity: &crate::result_directory::ResultIdentity,
    options: &ExportOptions,
    job: &Job,
    memory: &MemoryBudget,
) -> Result<crate::recovery_job::RecoveryCache, Box<dyn Error>> {
    job.start(Phase::Preparation, None)?;
    job.set_current(Phase::Preparation, "opening recovery cache")?;
    let opened =
        crate::recovery_job::RecoveryCache::open_for_export(identity, options, job, memory);
    match opened {
        Ok(cache) => Ok(cache),
        Err(error) => {
            job.finish(
                Phase::Preparation,
                if job.is_cancelled() {
                    PhaseOutcome::Cancelled
                } else {
                    PhaseOutcome::Failed
                },
            )?;
            Err(error)
        }
    }
}

fn print_completion(
    output: &mut impl Write,
    options: &ExportOptions,
    destination: &Path,
    count: u64,
    completion: &ExportCompletion,
) -> io::Result<()> {
    if options.recovery.quiet {
        return Ok(());
    }
    writeln!(
        output,
        "Exported {count} {} into {}",
        if count == 1 { "artifact" } else { "artifacts" },
        destination.display().to_string().escape_debug()
    )?;
    if !completion.complete {
        let components = completion
            .incomplete_components
            .iter()
            .map(|entry| entry.component)
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(
            output,
            "Partial export (exit 3). Incomplete work includes {components}. See summary.txt for details."
        )?;
        if let Some(memory) = completion
            .incomplete_components
            .iter()
            .find(|entry| entry.component == "recovery_memory")
        {
            writeln!(output, "{}", memory.reason)?;
        }
    }
    Ok(())
}

fn build_export(
    staging: &Path,
    options: &ExportOptions,
    limits: ArtifactLimits,
    context: &RecoveryContext<'_>,
    publication_sample: Option<&Cell<RecoveryPublicationSample>>,
) -> Result<(u64, ExportCompletion), Box<dyn Error>> {
    let collected = collect_export(staging, options, limits, context)?;
    let artifact_coverage = collected.artifacts.coverage();
    let evidence_coverage = collected.evidence.coverage();
    let tshark_complete = tshark_is_complete(&collected.tshark, collected.tshark_error.as_deref());
    let discovery = discovery_coverage(
        &collected.coverage,
        artifact_coverage,
        limits,
        &collected.recovery,
        tshark_complete,
        evidence_coverage,
    );
    let completion = export_completion(&ExportCompletionInputs {
        coverage: &collected.coverage,
        artifacts: artifact_coverage,
        recovery: &collected.recovery,
        tshark_required: options.require_tshark,
        tshark: &collected.tshark,
        tshark_error: collected.tshark_error.as_deref(),
        blocking_limitations: collected.limitations.blocking_count,
        evidence: evidence_coverage,
    });
    let has_limitations = super::limitations::limitations_required_for(
        collected.limitations.count,
        &collected.coverage,
        artifact_coverage.references_omitted,
        evidence_coverage.omitted_cases,
        collected.recovery.is_complete(),
        tshark_complete,
    );
    let artifact_count = artifact_coverage.unique_artifacts_retained;
    if let Some(job) = context.job {
        job.check_cancelled()?;
        job.start(Phase::Reports, None)?;
        job.set_current(Phase::Reports, "writing manifest and source evidence")?;
    }
    let report_result = finalize_staged_reports(
        staging,
        options,
        &completion,
        &discovery,
        collected,
        has_limitations,
        artifact_count,
        publication_sample,
    );
    if let Err(error) = report_result {
        finish_phase_on_error(context.job, Phase::Reports, error.as_ref());
        return Err(error);
    }
    if let Some(job) = context.job {
        job.finish(Phase::Reports, PhaseOutcome::Completed)?;
    }
    Ok((artifact_count, completion))
}

#[expect(
    clippy::too_many_arguments,
    reason = "report finalization consumes the already-assembled staging state"
)]
fn finalize_staged_reports(
    staging: &Path,
    options: &ExportOptions,
    completion: &ExportCompletion,
    discovery: &super::coverage::DiscoveryCoverage,
    mut collected: super::collection::CollectedExport,
    has_limitations: bool,
    artifact_count: u64,
    publication_sample: Option<&Cell<RecoveryPublicationSample>>,
) -> Result<(), Box<dyn Error>> {
    {
        let mut summary = Summary {
            capture: &options.capture,
            memory_limit: options.working_memory(),
            completion,
            coverage: &collected.coverage,
            discovery: *discovery,
            artifacts: &mut collected.artifacts,
            evidence: collected.evidence.coverage(),
            tshark: &collected.tshark,
            tshark_error: collected.tshark_error.as_deref(),
            limitations: &mut collected.limitations,
        };
        write_manifest(staging, &mut summary)?;
        write_summary(staging, &mut summary)?;
        write_limitations(staging, &summary)?;
    }
    collected.evidence.finish()?;
    collected.limitations.remove()?;

    let mut expected_names = collected.artifacts.file_names()?;
    expected_names.insert(OsString::from("manifest.json"));
    expected_names.insert(OsString::from("summary.txt"));
    expected_names.insert(OsString::from(evidence::SIDECAR_FILE_NAME));
    if has_limitations {
        expected_names.insert(OsString::from("limitations.txt"));
    }
    if let Some(publication_sample) = publication_sample {
        capture_publication_sample(
            publication_sample,
            &collected.coverage,
            &collected.artifacts,
            artifact_count,
        );
    }
    collected.artifacts.cleanup_index()?;
    validate_stage(staging, &expected_names)?;
    File::open(staging)?.sync_all()?;
    Ok(())
}

fn finish_phase_on_error(job: Option<&Job>, phase: Phase, error: &(dyn Error + 'static)) {
    if let Some(job) = job {
        let outcome = if crate::recovery_job::is_cancellation(error) {
            PhaseOutcome::Cancelled
        } else {
            PhaseOutcome::Failed
        };
        let _ = job.finish(phase, outcome);
    }
}

fn capture_publication_sample(
    target: &Cell<RecoveryPublicationSample>,
    coverage: &crate::workbench::full_source::FullSourceCoverage,
    artifacts: &ArtifactCollection,
    artifact_count: u64,
) {
    let source_set_sha256 = coverage
        .source
        .source_id
        .strip_prefix("sha256:")
        .and_then(l2_workbench::parse_sha256_digest);
    // The manifest writer already flushed this index; a failed diagnostic read is nonfatal
    let artifact = artifacts.first_artifact_sample().ok().flatten();
    target.set(RecoveryPublicationSample {
        source_set_sha256,
        source_basis: if source_set_sha256.is_some() {
            RecoveryPublicationSourceBasis::StagedManifest
        } else {
            RecoveryPublicationSourceBasis::Unavailable
        },
        artifact,
        artifact_count: Some(artifact_count),
    });
}

fn run_standard_input(
    options: &ExportOptions,
    output: &mut impl Write,
    job: &Job,
    destination: &Path,
) -> Result<bool, Box<dyn Error>> {
    // Reuse the caller's job-owned OS-monitored memory budget when available
    let fallback_memory = job
        .memory_budget()
        .is_none()
        .then(|| MemoryBudget::new(options.working_memory()));
    let context = RecoveryContext {
        memory: job.memory_budget().or(fallback_memory.as_ref()),
        cache: None,
        job: Some(job),
        options: &options.recovery,
    };
    job.start(Phase::Preparation, None)?;
    job.finish(Phase::Preparation, PhaseOutcome::Completed)?;
    let publication_sample = Cell::new(crate::publication_transition::initial_sample(None));
    let publication_started = Cell::new(false);
    let publication = publish::create_directory_with_precommit(
        destination,
        |staging| {
            let result = build_export(
                staging,
                options,
                ArtifactLimits::default(),
                &context,
                Some(&publication_sample),
            )?;
            job.check_cancelled()?;
            job.start(Phase::Publication, None)?;
            publication_started.set(true);
            Ok(result)
        },
        || {
            job.check_cancelled()?;
            Ok(())
        },
    );
    crate::publication_transition::record_result(job, &publication, publication_sample.get());
    let (count, completion) = match publication {
        Ok(result) => result,
        Err(error) => {
            if publication_started.get() {
                finish_phase_on_error(Some(job), Phase::Publication, &error);
            }
            return Err(error.into());
        }
    };
    job.finish(Phase::Publication, PhaseOutcome::Completed)?;
    print_completion(output, options, destination, count, &completion)?;
    Ok(completion.complete)
}

pub(super) fn destination(options: &ExportOptions) -> Result<PathBuf, Box<dyn Error>> {
    if let Some(path) = &options.output {
        return Ok(path.clone());
    }
    if options.capture == Path::new("-") {
        return Err("standard input requires --output NEW_DIRECTORY".into());
    }
    let name = options
        .capture
        .file_name()
        .filter(|name| !name.is_empty())
        .ok_or("capture path has no usable filename")?;
    let mut export_name = OsString::from(name);
    export_name.push(".export");
    Ok(options.capture.with_file_name(export_name))
}

fn validate_stage(directory: &Path, expected: &HashSet<OsString>) -> io::Result<()> {
    let mut remaining = expected.clone();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if !remaining.remove(&entry.file_name()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "export staging directory contains an unexpected entry",
            ));
        }
        let metadata = fs::symlink_metadata(entry.path())?;
        if !tshark_objects::safe_regular_file(&metadata) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "export staging entry is not a verified single-link file",
            ));
        }
    }
    if !remaining.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "export staging directory is missing a generated file",
        ));
    }
    Ok(())
}
