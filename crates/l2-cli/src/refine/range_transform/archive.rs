//! Validate derived ZIP spools and merge their bounded member reports

use super::super::{
    file_artifact::DerivedArtifact,
    range_members::retained_output_bytes,
    range_zip::{has_entry_or_depth_limit, zip_reader_limits},
};
use super::{JobReader, StreamContext, StreamObject, omit, omit_formatted};
use l2_workbench::{
    artifact::{
        AnalysisOmission, AnalyzedArtifact,
        zip::{
            ZipArtifactError, ZipArtifactReport, ZipReadError, ZipReaderBudget, ZipReaderLimits,
            inspect_zip_from_reader_with_source_sha256_and_memory,
        },
    },
    job::Counter,
};
use std::{
    error::Error,
    io::{Cursor, Seek, SeekFrom},
};

pub(super) fn inspect_archive(
    context: &mut StreamContext<'_>,
    object: &StreamObject,
) -> Result<(), Box<dyn Error>> {
    let prefix = object
        .observation
        .prefix
        .get(..object.observation.prefix_length)
        .ok_or("invalid stream prefix")?;
    if !prefix.starts_with(b"PK\x03\x04") && !prefix.starts_with(b"PK\x05\x06") {
        return Ok(());
    }
    let before = context.report_memory.bytes();
    if let Some(report) = parse_archive(context, object)? {
        retain_archive(context, object, report, before)?;
    }
    Ok(())
}

fn parse_archive(
    context: &mut StreamContext<'_>,
    object: &StreamObject,
) -> Result<Option<ZipArtifactReport>, Box<dyn Error>> {
    let receipt = object
        .derived
        .steps
        .last()
        .ok_or("stream receipt is missing")?;
    let mut file = object.derived.spool.file.try_clone()?;
    file.seek(SeekFrom::Start(0))?;
    parse_zip_reader(
        context,
        &mut file,
        receipt.output_length,
        &receipt.output_sha256,
        object.derived.steps.len(),
        ArchiveOrigin::Derived,
    )
}

pub(super) fn expand_carved_archive(
    context: &mut StreamContext<'_>,
    artifact: &AnalyzedArtifact,
    index: usize,
    depth: usize,
    file_count: usize,
) -> Result<(), Box<dyn Error>> {
    if let Some(archive) = parse_zip_reader(
        context,
        Cursor::new(artifact.bytes.as_slice()),
        artifact.bytes.len(),
        &artifact.sha256,
        depth,
        ArchiveOrigin::Carved,
    )? {
        merge_members(context, archive, index, depth, file_count)?;
    }
    Ok(())
}

// A derived prefix can be a false positive, while a carved member is already identified
#[derive(Clone, Copy)]
enum ArchiveOrigin {
    Derived,
    Carved,
}

fn parse_zip_reader(
    context: &mut StreamContext<'_>,
    input: impl std::io::Read + std::io::Seek,
    length: usize,
    sha256: &str,
    depth: usize,
    origin: ArchiveOrigin,
) -> Result<Option<ZipArtifactReport>, Box<dyn Error>> {
    let (limits, mut budget) = parser_limits(context, length)?;
    let initial = budget;
    let before = context.report_memory.bytes();
    let mut reader = JobReader {
        inner: input,
        job: context.job,
    };
    let result = inspect_zip_from_reader_with_source_sha256_and_memory(
        &mut reader,
        length,
        sha256,
        limits,
        depth,
        &mut budget,
        context.report_memory,
    );
    charge_parser(context, initial, budget)?;
    match result {
        Ok(archive) if has_entry_or_depth_limit(&archive) => {
            drop(archive);
            context.report_memory.try_resize(before)?;
            let message = match origin {
                ArchiveOrigin::Derived => {
                    "ZIP entry or depth limit prevented structural validation"
                }
                ArchiveOrigin::Carved => "carved ZIP expansion reached its entry or depth limit",
            };
            omit(context, None, message)?;
            Ok(None)
        }
        Ok(archive) => Ok(Some(archive)),
        Err(ZipReadError::Io(error)) => Err(error.into()),
        Err(ZipReadError::Memory(error)) => Err(error.into()),
        Err(ZipReadError::Format(
            ZipArtifactError::InvalidArchive | ZipArtifactError::AmbiguousEndRecords,
        )) if matches!(origin, ArchiveOrigin::Derived) => {
            context.report_memory.try_resize(before)?;
            Ok(None)
        }
        Err(error) => {
            context.report_memory.try_resize(before)?;
            let error_prefix = match origin {
                ArchiveOrigin::Derived => "derived ZIP inspection incomplete",
                ArchiveOrigin::Carved => "carved ZIP expansion incomplete",
            };
            omit_formatted(context, None, format_args!("{error_prefix}: {error}"))?;
            Ok(None)
        }
    }
}

fn parser_limits(
    context: &StreamContext<'_>,
    length: usize,
) -> Result<(ZipReaderLimits, ZipReaderBudget), Box<dyn Error>> {
    let retained = retained_output_bytes(context.report)?;
    let remaining = context
        .options
        .limits
        .max_total_output_bytes
        .saturating_sub(retained);
    let read = context.budget.work / 2;
    let expanded = context
        .budget
        .zip
        .min(remaining)
        .min(context.budget.work - read);
    let limits = zip_reader_limits(length, context.options, remaining, expanded);
    Ok((
        limits,
        ZipReaderBudget {
            read_bytes_remaining: read,
            expanded_bytes_remaining: expanded,
        },
    ))
}

fn charge_parser(
    context: &mut StreamContext<'_>,
    initial: ZipReaderBudget,
    remaining: ZipReaderBudget,
) -> Result<(), Box<dyn Error>> {
    let read = initial.read_bytes_remaining - remaining.read_bytes_remaining;
    let expanded = initial.expanded_bytes_remaining - remaining.expanded_bytes_remaining;
    let work = read.checked_add(expanded).ok_or("ZIP work overflows")?;
    context.budget.work = context
        .budget
        .work
        .checked_sub(work)
        .ok_or("ZIP work exceeded reservation")?;
    context.budget.zip = context
        .budget
        .zip
        .checked_sub(expanded)
        .ok_or("ZIP expansion exceeded reservation")?;
    context.report.work_bytes = context
        .report
        .work_bytes
        .checked_add(work)
        .ok_or("ZIP work overflows")?;
    context.report.zip_expanded_work_bytes = context
        .report
        .zip_expanded_work_bytes
        .checked_add(expanded)
        .ok_or("ZIP expansion work overflows")?;
    Ok(())
}

fn retain_archive(
    context: &mut StreamContext<'_>,
    object: &StreamObject,
    archive: ZipArtifactReport,
    report_memory_before: u64,
) -> Result<(), Box<dyn Error>> {
    let Some((index, file_count)) = next_index(context)? else {
        // Release the parsed archive and its report_memory charge when artifact limit is reached
        drop(archive);
        context.report_memory.try_resize(report_memory_before)?;
        return Ok(());
    };
    let depth = object.derived.steps.len();
    context.analysis.append_stream_archive(
        context.source_index,
        index,
        context.source,
        &context.report.source_sha256,
        &archive,
        DerivedArtifact::new(object.derived.clone(), context.memory, 1)?,
    )?;
    merge_members(context, archive, index, depth, file_count)?;
    context.job.increment(Counter::ValidatedArtifacts, 1)?;
    Ok(())
}

pub(super) fn next_index(
    context: &mut StreamContext<'_>,
) -> Result<Option<(usize, usize)>, Box<dyn Error>> {
    let files = context
        .analysis
        .file_artifacts
        .iter()
        .filter(|artifact| artifact.source_index == context.source_index);
    let file_count = files.clone().count();
    if context.report.artifacts.len().saturating_add(file_count)
        >= context.options.limits.max_artifacts
    {
        super::super::analysis_memory::reserve_omission(
            &mut context.report.omissions,
            context.omission_memory,
        )?;
        context
            .report
            .omissions
            .push(AnalysisOmission::ArtifactLimit {
                maximum: context.options.limits.max_artifacts,
            });
        return Ok(None);
    }
    let index = context
        .report
        .artifacts
        .iter()
        .map(|artifact| artifact.index)
        .chain(files.map(|artifact| artifact.artifact_index))
        .max()
        .map_or(Some(0), |value| value.checked_add(1))
        .ok_or("artifact index overflows")?;
    Ok(Some((index, file_count)))
}

fn merge_members(
    context: &mut StreamContext<'_>,
    archive: ZipArtifactReport,
    index: usize,
    depth: usize,
    file_count: usize,
) -> Result<(), Box<dyn Error>> {
    let mut options = context.options;
    options.limits.max_artifacts = options.limits.max_artifacts.saturating_sub(file_count);
    // Deduct signature-scan bytes already spent on file-backed artifacts for this source
    let file_signature_used = context
        .analysis
        .file_artifacts
        .iter()
        .filter(|artifact| {
            artifact.source_index == context.source_index && artifact.signatures_scanned
        })
        .try_fold(0_usize, |sum, artifact| {
            sum.checked_add(artifact.range.length)
        })
        .ok_or("signature work overflows")?;
    options.limits.max_signature_scan_bytes = options
        .limits
        .max_signature_scan_bytes
        .saturating_sub(file_signature_used);
    options.limits.max_total_work_bytes = context
        .report
        .work_bytes
        .checked_add(context.budget.work)
        .ok_or("member work limit overflows")?;
    options.limits.max_zip_expanded_bytes = context
        .report
        .zip_expanded_work_bytes
        .checked_add(context.budget.zip)
        .ok_or("member expansion limit overflows")?;
    options.limits.max_depth = options.limits.max_depth.saturating_sub(depth);
    let work_before = context.report.work_bytes;
    let expansion_before = context.report.zip_expanded_work_bytes;
    super::super::range_members::append_members(
        context.report,
        archive,
        index,
        options,
        context.omission_memory,
    )?;
    let work = context
        .report
        .work_bytes
        .checked_sub(work_before)
        .ok_or("member work decreased")?;
    context.budget.work = context
        .budget
        .work
        .checked_sub(work)
        .ok_or("member work exceeded budget")?;
    let nested = context
        .report
        .zip_expanded_work_bytes
        .checked_sub(expansion_before)
        .ok_or("nested ZIP accounting is invalid")?;
    context.budget.zip = context
        .budget
        .zip
        .checked_sub(nested)
        .ok_or("nested ZIP expansion exceeded budget")?;
    Ok(())
}

#[cfg(test)]
#[path = "../../../tests/unit_extracted/refine_range_transform_archive.rs"]
mod tests;
