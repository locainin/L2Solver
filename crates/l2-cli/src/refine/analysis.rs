//! Bounded artifact analysis, per-input caching, and evidence-case construction

mod cache;
mod sources;

pub(super) use cache::{analyze_source_cached, recovery_profile_name};
pub(super) use sources::AnalyzedSources;

use super::{
    input::{InputSet, LoadedSource, SourceData},
    invalid_input,
    policy::RefinePolicy,
};
use crate::arguments::{RecoveryOptions, RecoveryProfile};
use l2_workbench::{
    artifact::{
        AnalysisOmission, AnalysisStatus, ArtifactAnalysis, ArtifactAnalysisOptions,
        ArtifactOrigin, ArtifactValidationState,
    },
    job::{Counter, Job, MemoryBudget, MemoryClass, MemoryLease, Phase, cache::Cache},
};
use std::error::Error;

pub(super) const REFINE_ANALYZER_ALGORITHM_VERSION: u32 = 15;
pub(super) const CACHE_ANALYSIS_SCHEMA_VERSION: u32 = 1;
const MAX_CACHE_RECEIPT_BYTES: usize = 8 * 1024 * 1024;

#[cfg(test)]
#[path = "../../tests/refine/analysis_memory_lifetime.rs"]
mod memory_lifetime_tests;
#[cfg(test)]
#[path = "../../tests/refine/analysis_retained.rs"]
mod retained_tests;

// Report buffers must disappear before either of their live memory charges
struct SourceReport {
    report: ArtifactAnalysis,
    _source_digest_memory: Option<MemoryLease>,
    report_memory: Option<MemoryLease>,
    omission_memory: Option<MemoryLease>,
}

pub(super) fn analyze_sources(
    sources: &[LoadedSource],
    input_set: &InputSet,
    policy: &RefinePolicy,
    recovery: &RecoveryOptions,
    cache: Option<&Cache>,
    job: &Job,
    memory: &MemoryBudget,
) -> Result<AnalyzedSources, Box<dyn Error>> {
    let mut analysis = AnalyzedSources::new(policy.case_blob_limit, sources.len(), memory)?;
    let mut streaming = super::range_transform::StreamingBudget::new(policy, sources)?;
    for (source_index, source) in sources.iter().enumerate() {
        job.check_cancelled()?;
        job.set_current(
            Phase::TransformDiscovery,
            format!("analyzing {}", source.label.escape_debug()),
        )?;
        if let SourceData::Skipped(omission) = &source.data {
            analysis.append_skipped_source(source, *omission, memory)?;
            job.advance(Phase::TransformDiscovery, 1)?;
            continue;
        }
        // Every source shares the Case space left by earlier sources
        let remaining = policy
            .case_blob_limit
            .checked_sub(analysis.case.resource_usage().blob_bytes)
            .ok_or_else(|| invalid_input("case blob usage exceeds its limit"))?;
        let mut options = policy.analyzer;
        options.limits.max_total_output_bytes =
            options.limits.max_total_output_bytes.min(remaining);
        options.limits.max_zip_expanded_bytes = streaming.zip_remaining();
        if source.bytes().is_some() {
            options.limits.max_total_work_bytes = options
                .limits
                .max_total_work_bytes
                .min(streaming.work_remaining());
        }
        let mut source_report = if source.bytes().is_some() && remaining == 0 {
            no_case_space(source, policy.case_blob_limit, memory)?
        } else if source.bytes().is_some() {
            let (report, lease) =
                analyze_source_cached(source, options, recovery, cache, job, memory)?;
            SourceReport {
                report,
                _source_digest_memory: None,
                report_memory: Some(lease),
                omission_memory: None,
            }
        } else {
            analyze_file_source(FileAnalysis {
                analysis: &mut analysis,
                input: input_set,
                source_index,
                source,
                options,
                job,
                memory,
                streaming: &mut streaming,
                profile: recovery.profile,
            })?
        };
        let report = &mut source_report.report;
        if source.bytes().is_some() {
            streaming.charge_range_work(report.work_bytes)?;
            streaming.charge_zip_work(report.zip_expanded_work_bytes)?;
            // Source identity was reserved before analysis of any input began
            report.work_bytes = report
                .work_bytes
                .checked_add(source.length())
                .ok_or("source identity work overflows")?;
        }
        let expanded_members = expanded_member_count(report);
        analysis.append_source(source_index, source, source_report, memory)?;
        job.advance(Phase::Expansion, u64::try_from(expanded_members)?)?;
        job.advance(Phase::TransformDiscovery, 1)?;
    }
    Ok(analysis)
}

struct FileAnalysis<'a> {
    analysis: &'a mut AnalyzedSources,
    input: &'a InputSet,
    source_index: usize,
    source: &'a LoadedSource,
    options: ArtifactAnalysisOptions,
    job: &'a Job,
    memory: &'a MemoryBudget,
    streaming: &'a mut super::range_transform::StreamingBudget,
    profile: RecoveryProfile,
}

fn analyze_file_source(context: FileAnalysis<'_>) -> Result<SourceReport, Box<dyn Error>> {
    let FileAnalysis {
        analysis,
        input,
        source_index,
        source,
        mut options,
        job,
        memory,
        streaming,
        profile,
    } = context;
    // The source observation remains live after its scanner buffers are released
    let _observation_memory = super::range_transform::reserve_stream_object(memory)?;
    let observation_work = streaming.reserve_observation(source.length())?;
    streaming.begin_source()?;
    options.limits.max_total_work_bytes = streaming.range_work_limit(
        source.length(),
        options.limits.max_total_work_bytes,
        profile,
    );
    let range = source.analyze_ranges(
        input,
        source_index,
        options,
        job,
        memory,
        observation_work.is_some(),
    )?;
    let retained = retain_source_formats(
        analysis,
        source_index,
        source,
        range,
        options,
        streaming,
        job,
    )?;
    let mut source_report = SourceReport {
        report: retained.report,
        _source_digest_memory: Some(retained.source_digest_memory),
        report_memory: Some(retained.report_memory),
        omission_memory: Some(retained.omission_memory),
    };
    let report = &mut source_report.report;
    let report_memory = source_report
        .report_memory
        .as_mut()
        .ok_or("report memory is missing")?;
    let omission_memory = source_report
        .omission_memory
        .as_mut()
        .ok_or("omission memory is missing")?;
    let observation = retained.observation;
    // Source hashing is required even when syntax observation is skipped
    report.work_bytes = report
        .work_bytes
        .checked_add(source.length())
        .and_then(|work| work.checked_add(observation_work.unwrap_or(0)))
        .ok_or("stream observation work overflows")?;
    if let Some(observation) = observation {
        super::range_transform::append_streams(super::range_transform::StreamContext {
            analysis,
            input,
            source_index,
            source,
            observation,
            report,
            options,
            job,
            memory,
            report_memory,
            omission_memory,
            budget: streaming,
            profile,
        })?;
    } else {
        record_missing_observation(report, omission_memory)?;
    }
    record_analysis_work(job, report)?;
    Ok(source_report)
}

fn record_missing_observation(
    report: &mut ArtifactAnalysis,
    memory: &mut MemoryLease,
) -> Result<(), Box<dyn Error>> {
    super::analysis_memory::reserve_omission(&mut report.omissions, memory)?;
    let reason = super::analysis_memory::copy_message(
        "stream observation work budget is exhausted",
        memory,
    )?;
    report.omissions.push(
        l2_workbench::artifact::AnalysisOmission::SourceStreamTransform {
            operation: None,
            reason,
        },
    );
    Ok(())
}

struct RetainedSource {
    report: ArtifactAnalysis,
    observation: Option<super::range_transform::Observation>,
    report_memory: MemoryLease,
    omission_memory: MemoryLease,
    source_digest_memory: MemoryLease,
}

fn retain_source_formats(
    analysis: &mut AnalyzedSources,
    source_index: usize,
    source: &LoadedSource,
    range: super::input::RangeAnalysis,
    options: ArtifactAnalysisOptions,
    streaming: &mut super::range_transform::StreamingBudget,
    job: &Job,
) -> Result<RetainedSource, Box<dyn Error>> {
    let mut omission_memory = range.omission_memory;
    let mut report = range.report;
    streaming.charge_range_work(report.work_bytes)?;
    let mut next_file_index = report.artifacts.len();
    if let Some(archive) = range.archive {
        let previous_work = report.work_bytes;
        if range.retain_source {
            let parent_index = next_file_index;
            next_file_index += 1;
            analysis.append_file_archive(
                source_index,
                parent_index,
                source,
                &report.source_sha256,
                &archive,
            )?;
            job.increment(Counter::ValidatedArtifacts, 1)?;
            super::range_members::append_members(
                &mut report,
                archive,
                parent_index,
                options,
                &mut omission_memory,
            )?;
        } else {
            super::range_members::append_source_members(
                &mut report,
                archive,
                options,
                &mut omission_memory,
            )?;
        }
        streaming.charge_range_work(
            report
                .work_bytes
                .checked_sub(previous_work)
                .ok_or("range member work decreased")?,
        )?;
    }
    if let Some(png) = range.png {
        let artifact_index = report
            .artifacts
            .iter()
            .map(|artifact| artifact.index)
            .max()
            .map_or(next_file_index, |index| next_file_index.max(index + 1));
        analysis.append_file_png(
            source_index,
            artifact_index,
            source,
            &report.source_sha256,
            png,
        )?;
        job.increment(Counter::ValidatedArtifacts, 1)?;
    }
    streaming.charge_zip_work(report.zip_expanded_work_bytes)?;
    Ok(RetainedSource {
        report,
        observation: range.observation,
        report_memory: range.report_memory,
        omission_memory,
        source_digest_memory: range.source_digest_memory,
    })
}

fn no_case_space(
    source: &LoadedSource,
    maximum: usize,
    memory: &MemoryBudget,
) -> Result<SourceReport, Box<dyn Error>> {
    let mut lease = memory.try_reserve(MemoryClass::Executor, 0)?;
    let source_sha256 = super::analysis_memory::copy_message(
        source
            .digest()
            .ok_or_else(|| invalid_input("memory source digest is missing"))?,
        &mut lease,
    )?;
    let mut omissions = Vec::new();
    super::analysis_memory::grow_vec_exact(&mut omissions, &mut lease, 1)?;
    omissions.push(l2_workbench::artifact::AnalysisOmission::CaseBlobLimit { maximum });
    let report = ArtifactAnalysis {
        source_sha256,
        source_length: source.length(),
        artifacts: Vec::new(),
        status: AnalysisStatus::Partial,
        omissions,
        region_transform_reports: Vec::new(),
        work_bytes: 0,
        zip_expanded_work_bytes: 0,
    };
    Ok(SourceReport {
        report,
        _source_digest_memory: None,
        report_memory: Some(lease),
        omission_memory: None,
    })
}

fn expanded_member_count(report: &ArtifactAnalysis) -> usize {
    report
        .artifacts
        .iter()
        .flat_map(|artifact| &artifact.origins)
        .filter(|origin| {
            matches!(
                origin,
                ArtifactOrigin::ArchiveMember { .. } | ArtifactOrigin::SourceArchiveMember { .. }
            )
        })
        .count()
}

fn record_analysis_work(job: &Job, report: &ArtifactAnalysis) -> Result<(), Box<dyn Error>> {
    let transforms = report
        .artifacts
        .iter()
        .flat_map(|artifact| &artifact.origins)
        .filter(|origin| matches!(origin, ArtifactOrigin::Transformation { .. }))
        .count();
    let expanded_members = expanded_member_count(report);
    let validated = report
        .artifacts
        .iter()
        .filter(|artifact| artifact.validation.state == ArtifactValidationState::Validated)
        .count();
    job.increment(
        Counter::CandidatesExamined,
        u64::try_from(report.artifacts.len())?,
    )?;
    job.increment(Counter::Transforms, u64::try_from(transforms)?)?;
    job.increment(Counter::ExpandedMembers, u64::try_from(expanded_members)?)?;
    job.increment(Counter::ValidatedArtifacts, u64::try_from(validated)?)?;
    Ok(())
}

fn analysis_reason(report: &ArtifactAnalysis) -> Option<String> {
    if let Some((max_object_bytes, omitted_candidates, signature_scans_omitted, uncovered_range)) =
        report.omissions.iter().find_map(|omission| {
            if let AnalysisOmission::SourceRangeCoverage {
                max_object_bytes,
                omitted_candidates,
                signature_scans_omitted,
                uncovered_range,
                ..
            } = omission
            {
                Some((
                    *max_object_bytes,
                    *omitted_candidates,
                    *signature_scans_omitted,
                    *uncovered_range,
                ))
            } else {
                None
            }
        })
    {
        let uncovered_bytes = uncovered_range.map_or(0, |range| range.length);
        return Some(format!(
            "range analysis searches for embedded PNG and ZIP objects; objects up to {max_object_bytes} bytes fit across windows, subject to budgets; ZIP end observation is subject to work and candidate limits; {uncovered_bytes} source bytes lacked complete range coverage, {omitted_candidates} candidates and {signature_scans_omitted} signature scans were omitted; streaming whole-source transforms cover only selected encodings and compression; see artifact validation and member omissions for structural and expansion results"
        ));
    }
    match report.status {
        AnalysisStatus::Complete => None,
        AnalysisStatus::Unsupported => Some(String::from(
            "no supported object or canonical derivation was found",
        )),
        AnalysisStatus::Partial if !report.omissions.is_empty() => Some(format!(
            "bounded analysis omitted work or outputs; see {} source omission(s)",
            report.omissions.len()
        )),
        AnalysisStatus::Partial => Some(region_analysis_reason(report)),
    }
}

fn region_analysis_reason(report: &ArtifactAnalysis) -> String {
    let mut incomplete_report_count = 0_usize;
    let mut omitted_region_count = 0_usize;
    let mut omitted_region_bytes = 0_usize;
    let mut omitted_proposals = 0_usize;
    let mut omitted_assessments = 0_usize;
    for artifact_report in &report.region_transform_reports {
        let coverage = artifact_report.report.coverage;
        if !coverage.complete {
            incomplete_report_count = incomplete_report_count.saturating_add(1);
            omitted_region_count = omitted_region_count
                .saturating_add(coverage.omissions.regions)
                .saturating_add(coverage.omissions.cues)
                .saturating_add(coverage.omissions.invalid_cues)
                .saturating_add(coverage.omissions.incomplete_regions);
            omitted_region_bytes = omitted_region_bytes
                .saturating_add(coverage.omissions.scan_bytes)
                .saturating_add(coverage.omissions.region_bytes);
        }
        for region in &artifact_report.report.regions {
            omitted_proposals =
                omitted_proposals.saturating_add(region.proposal_report.omissions.candidates);
            omitted_assessments =
                omitted_assessments.saturating_add(region.proposal_report.omissions.reports);
        }
    }
    if incomplete_report_count > 0 {
        format!(
            "bounded region search was incomplete ({omitted_region_count} range or cue(s) and {omitted_region_bytes} byte(s) omitted)"
        )
    } else if omitted_proposals > 0 || omitted_assessments > 0 {
        format!(
            "bounded region syntax checks omitted {omitted_proposals} candidate(s) and {omitted_assessments} assessment(s)"
        )
    } else {
        String::from("one or more bounded analysis stages were incomplete")
    }
}

#[cfg(test)]
#[path = "../../tests/unit_extracted/refine_analysis.rs"]
mod unit_tests;
