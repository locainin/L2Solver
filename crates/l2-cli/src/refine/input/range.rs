//! Streaming range analysis, PNG/ZIP boundary discovery, and file-backed source scanning

use super::super::{analysis_memory, invalid_input, range_transform, range_zip};
use super::snapshot::{
    CancellableReader, MetadataFingerprint, check_meta, open_identity_source, read_len_with_eof,
};
use super::{InputSet, InputSpec, LoadedSource, SourceData};
use l2_workbench::{
    artifact::{
        AnalysisFormat, AnalysisOmission, ArtifactAnalysis, ArtifactAnalysisOptions, PNG_SIGNATURE,
        StreamMemory, StreamPngBoundary, StreamSourceAnalysis, StreamZipEnd, ZipEndObservation,
        ZipEndScanLimits, analyze_artifacts_observing_zip_ends, zip::ZipArtifactReport,
    },
    job::{Job, MemoryBudget, MemoryClass, MemoryError, MemoryLease},
};
use std::{
    error::Error,
    fs::File,
    io::{self, Read, Seek, SeekFrom},
};

pub(in crate::refine) struct RangeSource {
    pub(super) length: usize,
    pub(super) metadata: MetadataFingerprint,
}

pub(in crate::refine) struct AdmittedPngBoundary {
    pub(in crate::refine) boundary: StreamPngBoundary,
    // The digest must be dropped before its charge is released
    pub(in crate::refine) memory: MemoryLease,
}

pub(in crate::refine) struct RangeAnalysis {
    pub(in crate::refine) report: ArtifactAnalysis,
    pub(in crate::refine) archive: Option<ZipArtifactReport>,
    pub(in crate::refine) retain_source: bool,
    pub(in crate::refine) png: Option<AdmittedPngBoundary>,
    pub(in crate::refine) observation: Option<range_transform::Observation>,
    pub(in crate::refine) report_memory: MemoryLease,
    pub(in crate::refine) omission_memory: MemoryLease,
    pub(in crate::refine) source_digest_memory: MemoryLease,
}

impl RangeSource {
    // Verify the reopened descriptor against the original range before reading
    fn open_checked<'a>(
        &self,
        input: &'a InputSet,
        index: usize,
        changed: &'static str,
    ) -> Result<(&'a InputSpec, File), Box<dyn Error>> {
        let spec = input
            .sources
            .get(index)
            .ok_or_else(|| invalid_input("range source index is missing"))?;
        let file = open_identity_source(input, spec)?;
        check_meta(&file, &self.metadata, changed)?;
        Ok((spec, file))
    }
}

impl LoadedSource {
    pub(in crate::refine) fn with_range_reader<T>(
        &self,
        input_set: &InputSet,
        source_index: usize,
        job: &Job,
        action: impl FnOnce(&mut CancellableReader<'_, File>) -> T,
    ) -> Result<Option<T>, Box<dyn Error>> {
        let SourceData::File(source) = &self.data else {
            return Err(invalid_input("source is not range-backed"));
        };
        let read_bytes =
            read_len_with_eof(source.length, "source transform read length overflows")?;
        if !input_set.reserve_extra_reads(read_bytes)? {
            return Ok(None);
        }
        let (spec, file) = source.open_checked(
            input_set,
            source_index,
            "input artifact changed before streaming transformation",
        )?;
        let mut reader = CancellableReader::new(file, job);
        let result = action(&mut reader);
        let file = reader.into_inner();
        check_meta(
            &file,
            &source.metadata,
            "input artifact changed during streaming transformation",
        )?;
        confirm_range_source_name(input_set, spec, source)?;
        Ok(Some(result))
    }

    pub(in crate::refine) fn analyze_ranges(
        &self,
        input_set: &InputSet,
        source_index: usize,
        mut options: ArtifactAnalysisOptions,
        job: &Job,
        memory: &MemoryBudget,
        observe_transforms: bool,
    ) -> Result<RangeAnalysis, Box<dyn Error>> {
        let SourceData::File(source) = &self.data else {
            return Err(invalid_input("source is not range-backed"));
        };
        let (spec, mut file) = source.open_checked(
            input_set,
            source_index,
            "input artifact changed before range analysis",
        )?;
        let complete_work_limit = options.limits.max_total_work_bytes;
        let tail = probe_source_tail(
            &mut file,
            source.length,
            &mut options,
            input_set,
            job,
            memory,
        )?;
        file.seek(SeekFrom::Start(0))?;
        let required = read_len_with_eof(source.length, "source read length overflows")?;
        input_set.budget.reserve(required)?;
        let mut reader = CancellableReader::new(file, job);
        let checkpoint = tail
            .candidate
            .as_ref()
            .and_then(|candidate| (candidate.length < source.length).then_some(candidate.length));
        let ScannedSource {
            mut report_memory,
            mut omission_memory,
            scanned,
            observation,
            mut png,
            source_digest_memory,
            probe,
        } = analyze_source_stream(
            &mut reader,
            source.length,
            options,
            checkpoint,
            memory,
            observe_transforms,
        )?;
        let mut report = scanned.analysis;
        record_tail_work(
            &mut report,
            &mut omission_memory,
            tail.work_bytes,
            tail.omission,
        )?;
        options.limits.max_total_work_bytes = complete_work_limit;
        let mut file = reader.into_inner();
        confirm_range_content(&file, source, spec, &report.source_sha256)?;
        let (archive, retain_source) = inspect_source_archive(
            &mut file,
            ObservedArchiveEnds {
                tail: tail.candidate,
                probe,
            },
            &mut report,
            options,
            input_set,
            job,
            (&mut report_memory, &mut omission_memory),
        )?;
        png = retain_png_range(png, &mut report, input_set, &mut omission_memory)?;
        check_meta(
            &file,
            &source.metadata,
            "input artifact changed during range analysis",
        )?;
        confirm_range_source_name(input_set, spec, source)?;
        Ok(RangeAnalysis {
            report,
            archive,
            retain_source,
            png,
            observation,
            report_memory,
            omission_memory,
            source_digest_memory,
        })
    }
}

fn push_zip_omission(
    report: &mut ArtifactAnalysis,
    memory: &mut MemoryLease,
    reason: String,
) -> Result<(), Box<dyn Error>> {
    analysis_memory::reserve_omission(&mut report.omissions, memory)?;
    report
        .omissions
        .push(AnalysisOmission::SourceRangeValidationLimit {
            format: AnalysisFormat::Zip,
            reason,
        });
    Ok(())
}

fn push_output_read_omission(
    report: &mut ArtifactAnalysis,
    memory: &mut MemoryLease,
    input: &InputSet,
    length: u64,
) -> Result<(), Box<dyn Error>> {
    analysis_memory::reserve_omission(&mut report.omissions, memory)?;
    report
        .omissions
        .push(AnalysisOmission::SourceRangeOutputReadLimit {
            length,
            remaining: input.extra_read_bytes(),
            maximum: input.budget.maximum(),
        });
    Ok(())
}

fn confirm_range_content(
    file: &File,
    source: &RangeSource,
    spec: &InputSpec,
    sha256: &str,
) -> Result<(), Box<dyn Error>> {
    check_meta(
        file,
        &source.metadata,
        "input artifact changed during range analysis",
    )?;
    if spec
        .expected_sha256
        .as_deref()
        .is_some_and(|expected| expected != sha256)
    {
        return Err(invalid_input("artifact hash does not match its manifest"));
    }
    Ok(())
}

struct SourceTail {
    candidate: Option<range_zip::ZipCandidate>,
    work_bytes: usize,
    omission: Option<&'static str>,
}

fn probe_source_tail(
    file: &mut File,
    length: usize,
    options: &mut ArtifactAnalysisOptions,
    input: &InputSet,
    job: &Job,
    memory: &MemoryBudget,
) -> Result<SourceTail, Box<dyn Error>> {
    let result = range_zip::probe_tail(
        file,
        length,
        options.limits.max_input_bytes,
        input,
        job,
        memory,
        options.limits.max_total_work_bytes.saturating_sub(1),
    )?;
    let (candidate, work_bytes, omission) = match result {
        range_zip::TailProbe::Skipped => (None, 0, None),
        range_zip::TailProbe::ReadLimit => {
            (None, 0, Some("ZIP tail hint exceeds the source read limit"))
        }
        range_zip::TailProbe::WorkLimit => (
            None,
            0,
            Some("ZIP tail hint exceeds the remaining work limit"),
        ),
        range_zip::TailProbe::Scanned {
            candidate,
            work_bytes,
        } => {
            options.limits.max_total_work_bytes -= work_bytes;
            (candidate, work_bytes, None)
        }
    };
    Ok(SourceTail {
        candidate,
        work_bytes,
        omission,
    })
}

fn record_tail_work(
    report: &mut ArtifactAnalysis,
    memory: &mut MemoryLease,
    work_bytes: usize,
    omission: Option<&str>,
) -> Result<(), Box<dyn Error>> {
    report.work_bytes = report
        .work_bytes
        .checked_add(work_bytes)
        .ok_or("ZIP tail work overflows")?;
    if let Some(message) = omission {
        let reason = analysis_memory::copy_message(message, memory)?;
        push_zip_omission(report, memory, reason)?;
    }
    Ok(())
}

fn retain_png_range(
    png: Option<AdmittedPngBoundary>,
    report: &mut ArtifactAnalysis,
    input: &InputSet,
    omission_memory: &mut MemoryLease,
) -> Result<Option<AdmittedPngBoundary>, Box<dyn Error>> {
    let Some(boundary) = png else { return Ok(None) };
    if report.artifacts.iter().any(|artifact| {
        artifact.sha256 == boundary.boundary.sha256
            && artifact.bytes.len() == boundary.boundary.range.length
    }) {
        return Ok(None);
    }
    let length = u64::try_from(boundary.boundary.range.length)?;
    if input.reserve_source_output(length)? {
        return Ok(Some(boundary));
    }
    push_output_read_omission(report, omission_memory, input, length)?;
    Ok(None)
}

pub(super) struct ScannedSource {
    pub(super) scanned: StreamSourceAnalysis,
    pub(super) png: Option<AdmittedPngBoundary>,
    pub(super) probe: AdmittedArchiveProbe,
    pub(super) observation: Option<range_transform::Observation>,
    pub(super) report_memory: MemoryLease,
    pub(super) omission_memory: MemoryLease,
    pub(super) source_digest_memory: MemoryLease,
}

pub(super) struct AdmittedArchiveProbe {
    pub(super) prefix_sha256: Option<String>,
    pub(super) stream: Option<ZipEndObservation>,
    // Keep the source buffers alive until their accounting is released
    pub(super) memory: MemoryLease,
}

pub(super) fn analyze_source_stream(
    reader: &mut impl Read,
    length: usize,
    options: ArtifactAnalysisOptions,
    checkpoint: Option<usize>,
    memory: &MemoryBudget,
    observe_transforms: bool,
) -> Result<ScannedSource, Box<dyn Error>> {
    let mut signature = [0_u8; PNG_SIGNATURE.len()];
    let count = length.min(signature.len());
    let prefix = signature
        .get_mut(..count)
        .ok_or_else(|| invalid_input("source prefix length is invalid"))?;
    reader.read_exact(prefix)?;
    // Feed the already-read prefix to the analyzer without reopening the source
    let is_png = count == signature.len() && signature == PNG_SIGNATURE;
    let (mut scratch, mut retained) = analysis_memory::reserve(memory, length, options, is_png)?;
    let mut omissions = memory.try_reserve(MemoryClass::Executor, 0)?;
    let prefix = signature
        .get(..count)
        .ok_or_else(|| invalid_input("source prefix length is invalid"))?;
    let complete = io::Cursor::new(prefix).chain(reader);
    let mut complete = range_transform::ObservingReader::new(complete, observe_transforms);
    let (stream_options, limits) = stream_scan_options(length, options, is_png);
    let mut png_metadata = memory.try_reserve(MemoryClass::Executor, 0)?;
    let mut result = analyze_artifacts_observing_zip_ends(
        &mut complete,
        length,
        stream_options,
        checkpoint,
        is_png,
        limits,
        Some(StreamMemory {
            png_metadata: &mut png_metadata,
            report: &mut retained,
        }),
    )
    .map_err(stream_error)?;
    // Scanner scratch covers these records until their retained lease is charged
    analysis_memory::charge_existing_omissions(&result.analysis.omissions, &mut omissions)?;
    let source_bytes = u64::try_from(result.analysis.source_sha256.capacity())?;
    let png_bytes = u64::try_from(result.png.as_ref().map_or(0, |png| png.sha256.capacity()))?;
    let probe_bytes = u64::try_from(scanner_probe_bytes(&result)?)?;
    let total = source_bytes
        .checked_add(png_bytes)
        .and_then(|bytes| bytes.checked_add(probe_bytes))
        .ok_or("scanner output charge overflows")?;
    // Split the existing workspace charge while every returned buffer is still alive
    let Some(mut outputs) = scratch.split_off(total) else {
        return Err("scanner output charge is missing".into());
    };
    let Some(source_digest_memory) = outputs.split_off(source_bytes) else {
        drop(result);
        drop(outputs);
        return Err("scanner source digest charge is missing".into());
    };
    let Some(png_memory) = outputs.split_off(png_bytes) else {
        drop(result);
        drop(source_digest_memory);
        drop(outputs);
        return Err("scanner PNG digest charge is missing".into());
    };
    let png = result.png.take().map(|boundary| AdmittedPngBoundary {
        boundary,
        memory: png_memory,
    });
    let probe = AdmittedArchiveProbe {
        prefix_sha256: result.prefix_sha256.take(),
        stream: result.zip_observation.take(),
        memory: outputs,
    };
    drop(scratch);
    Ok(ScannedSource {
        scanned: result,
        png,
        probe,
        observation: complete.finish(),
        report_memory: retained,
        omission_memory: omissions,
        source_digest_memory,
    })
}

fn stream_scan_options(
    length: usize,
    options: ArtifactAnalysisOptions,
    is_png: bool,
) -> (ArtifactAnalysisOptions, ZipEndScanLimits) {
    let mut stream_options = options;
    // Leave work for canonical ZIP validation after observing source markers
    let total_work = options.limits.max_total_work_bytes;
    let zip_work = if total_work >= 1024 * 1024 {
        (total_work / 8).min(16 * 1024 * 1024)
    } else {
        0
    };
    stream_options.limits.max_total_work_bytes -= zip_work;
    let remaining = if is_png && length < stream_options.limits.max_total_work_bytes {
        stream_options.limits.max_total_work_bytes - length
    } else {
        stream_options.limits.max_total_work_bytes
    };
    let marker_work = if length <= remaining / 2 {
        length
    } else {
        remaining / 16
    };
    let limits = ZipEndScanLimits {
        max_scan_bytes: length.min(marker_work),
        max_candidates: (options.limits.max_input_bytes / 256).min(64),
    };
    (stream_options, limits)
}

fn scanner_probe_bytes(result: &StreamSourceAnalysis) -> Result<usize, Box<dyn Error>> {
    let mut bytes = result.prefix_sha256.as_ref().map_or(0, String::capacity);
    if let Some(observation) = &result.zip_observation {
        let candidates = observation
            .candidates
            .capacity()
            .checked_mul(std::mem::size_of::<StreamZipEnd>())
            .ok_or("ZIP observation size overflows")?;
        bytes = bytes
            .checked_add(candidates)
            .ok_or("ZIP observation size overflows")?;
        for candidate in &observation.candidates {
            bytes = bytes
                .checked_add(candidate.sha256.capacity())
                .ok_or("ZIP observation size overflows")?;
        }
    }
    Ok(bytes)
}

pub(in crate::refine) fn stream_error(error: io::Error) -> Box<dyn Error> {
    if let Some(memory) = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<MemoryError>())
    {
        Box::new(*memory)
    } else {
        Box::new(error)
    }
}

fn confirm_range_source_name(
    input: &InputSet,
    spec: &InputSpec,
    source: &RangeSource,
) -> Result<(), Box<dyn Error>> {
    // Confirm the name still resolves to the same opened object
    let named = open_identity_source(input, spec)?;
    check_meta(
        &named,
        &source.metadata,
        "input artifact changed during range analysis",
    )?;
    input.check_directory_location()
}

pub(super) struct ObservedArchiveEnds {
    pub(super) tail: Option<range_zip::ZipCandidate>,
    pub(super) probe: AdmittedArchiveProbe,
}

fn inspect_source_archive(
    file: &mut File,
    mut ends: ObservedArchiveEnds,
    report: &mut ArtifactAnalysis,
    options: ArtifactAnalysisOptions,
    input: &InputSet,
    job: &Job,
    memory: (&mut MemoryLease, &mut MemoryLease),
) -> Result<(Option<ZipArtifactReport>, bool), Box<dyn Error>> {
    let (memory, omission_memory) = memory;
    let candidates = source_zip_candidates(&mut ends, report, omission_memory)?;
    for candidate in candidates {
        let Some(archive) = range_zip::inspect(
            file,
            candidate.end,
            &candidate.sha256,
            report,
            options,
            input,
            job,
            memory,
            omission_memory,
        )?
        else {
            continue;
        };
        let length = u64::try_from(candidate.end)?;
        let retain = input.reserve_source_output(length)?;
        if !retain {
            push_output_read_omission(report, omission_memory, input, length)?;
        }
        return Ok((Some(archive), retain));
    }
    Ok((None, false))
}

pub(super) fn source_zip_candidates(
    ends: &mut ObservedArchiveEnds,
    report: &mut ArtifactAnalysis,
    omission_memory: &mut MemoryLease,
) -> Result<Vec<StreamZipEnd>, Box<dyn Error>> {
    let mut candidates = if let Some(observation) = ends.probe.stream.take() {
        if observation.unscanned_bytes > 0 || observation.omitted_candidates > 0 {
            let reason = analysis_memory::format_message(
                format_args!(
                    "ZIP end observation left {} bytes unscanned and omitted {} candidates",
                    observation.unscanned_bytes, observation.omitted_candidates
                ),
                omission_memory,
            )?;
            push_zip_omission(report, omission_memory, reason)?;
        }
        observation.candidates
    } else {
        Vec::new()
    };
    let mut multiple = false;
    if let Some(tail) = ends.tail.take() {
        multiple = tail.multiple_boundaries;
        if !candidates
            .iter()
            .any(|candidate| candidate.end == tail.length)
        {
            let sha256 = if tail.length == report.source_length {
                analysis_memory::copy_message(&report.source_sha256, &mut ends.probe.memory)?
            } else {
                ends.probe
                    .prefix_sha256
                    .take()
                    .ok_or_else(|| invalid_input("ZIP boundary digest is missing"))?
            };
            analysis_memory::grow_vec_exact(&mut candidates, &mut ends.probe.memory, 1)?;
            candidates.push(StreamZipEnd {
                end: tail.length,
                sha256,
            });
        }
    }
    if multiple || candidates.len() > 1 {
        let reason = analysis_memory::copy_message(
            "multiple ZIP end boundaries were found; candidates were checked until one validated",
            omission_memory,
        )?;
        push_zip_omission(report, omission_memory, reason)?;
    }
    candidates.sort_unstable_by_key(|candidate| std::cmp::Reverse(candidate.end));
    Ok(candidates)
}
