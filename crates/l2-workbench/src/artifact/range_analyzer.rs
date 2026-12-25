//! Stream bounded source windows through the existing embedded-object validators

use super::{
    AnalysisBoundary, AnalysisFormat, AnalysisOmission, AnalysisStatus, AnalyzedArtifact,
    ArtifactAnalysis, ArtifactAnalysisOptions, ArtifactOrigin, ArtifactValidationState,
    EmbeddedDiscoveryLimits, EmbeddedFormat, EmbeddedValidationEvidence, FileRange, PngLimits,
    ValidationSummary, ZipEndObservation, ZipEndScanLimits, discover_embedded_objects_with_work,
    lease, signatures::count_file_signature_matches, source_hash::SourceHasher,
    zip::ZipArtifactLimits,
};
use crate::job::{LeaseAllocError, MemoryLease};
use std::io::{self, Read};

// Two windows fit within the caller's in-memory input budget
const MAX_WINDOW_STEP_BYTES: usize = 4 * 1024 * 1024;
const HASH_TAIL_BYTES: usize = 64 * 1024;

/// A validated PNG boundary and digest collected during the source pass
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamPngBoundary {
    /// Exact PNG range ending immediately after IEND
    pub range: FileRange,
    /// SHA-256 of that range, excluding any following bytes
    pub sha256: String,
    /// Number of CRC-checked chunks
    pub chunk_count: usize,
}

/// Source analysis, an optional PNG boundary, and an optional prefix digest
pub struct StreamSourceAnalysis {
    /// Bounded rolling source analysis and the digest of the complete source
    pub analysis: ArtifactAnalysis,
    /// PNG structure when the source starts with a valid, affordable PNG
    pub png: Option<StreamPngBoundary>,
    /// SHA-256 at a requested prefix boundary, captured during the source pass
    pub prefix_sha256: Option<String>,
    /// Optional bounded observation of unvalidated ZIP end records
    pub zip_observation: Option<ZipEndObservation>,
}

/// Shared live-memory leases used by one streaming source analysis
pub struct StreamMemory<'a> {
    /// Temporary PNG chunk metadata
    pub png_metadata: &'a mut MemoryLease,
    /// Retained range bytes and provenance, held until the report is dropped
    pub report: &'a mut MemoryLease,
}

/// Analyze bounded PNG and ZIP ranges while hashing the complete source stream
///
/// Only objects no larger than half the in-memory input limit, capped at 4 MiB, are
/// guaranteed to fit across a window boundary. Whole-source transformations and recursive
/// archive expansion are not performed, so the result is always partial. The reader must
/// begin at the first source byte and remain stable throughout the call.
///
/// # Errors
/// Returns an I/O error when the source length changes, reading fails, policy limits are
/// invalid, or bounded analysis storage cannot be allocated
pub fn analyze_artifacts_from_reader(
    reader: &mut impl Read,
    source_length: usize,
    options: ArtifactAnalysisOptions,
) -> io::Result<ArtifactAnalysis> {
    let mut reader = ScannedReader::new(reader, source_length, options, None, None, None)?;
    reader.drain_source()?;
    Ok(reader.finish()?.0)
}

/// Observe possible ZIP ends while performing the same source pass and optional PNG scan
///
/// Observed markers are candidates only. The caller must validate every selected range
/// with the canonical ZIP parser. Observation work is charged to the shared work limit.
///
/// # Errors
/// Returns an I/O or policy error if the work allowance or reader is invalid
pub fn analyze_artifacts_observing_zip_ends(
    reader: &mut impl Read,
    source_length: usize,
    options: ArtifactAnalysisOptions,
    checkpoint: Option<usize>,
    scan_png: bool,
    limits: ZipEndScanLimits,
    memory: Option<StreamMemory<'_>>,
) -> io::Result<StreamSourceAnalysis> {
    let (png_memory, report_memory) = memory.map_or((None, None), |memory| {
        (Some(memory.png_metadata), Some(memory.report))
    });
    // Charge retained range data into a sibling lease so errors leave the caller's lease intact
    let mut pending_report = report_memory
        .as_deref()
        .map(|lease| lease.try_sibling(0))
        .transpose()
        .map_err(io::Error::other)?;
    let scan_work = source_length.min(limits.max_scan_bytes);
    let mut scan_options = options;
    scan_options.limits.max_total_work_bytes = options
        .limits
        .max_total_work_bytes
        .checked_sub(scan_work)
        .filter(|remaining| *remaining > 0)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "ZIP observation exceeds the byte-work limit",
            )
        })?;
    let mut result = if scan_png {
        analyze_png_inner(
            reader,
            source_length,
            scan_options,
            checkpoint,
            Some(limits),
            png_memory.as_deref(),
            pending_report.as_mut(),
        )?
    } else {
        let mut reader = ScannedReader::new(
            reader,
            source_length,
            scan_options,
            checkpoint,
            Some(limits),
            pending_report.as_mut(),
        )?;
        reader.drain_source()?;
        let (analysis, prefix_sha256, zip_observation) = reader.finish()?;
        StreamSourceAnalysis {
            analysis,
            png: None,
            prefix_sha256,
            zip_observation,
        }
    };
    let Some(total_work) = result.analysis.work_bytes.checked_add(scan_work) else {
        drop(result);
        return Err(io::Error::other("ZIP observation work overflows"));
    };
    result.analysis.work_bytes = total_work;
    if let (Some(caller_report), Some(pending)) = (report_memory, pending_report) {
        caller_report.absorb(pending);
    }
    Ok(result)
}

#[expect(
    clippy::too_many_lines,
    reason = "PNG validation and the shared source stream form one pass"
)]
fn analyze_png_inner(
    reader: &mut impl Read,
    source_length: usize,
    options: ArtifactAnalysisOptions,
    checkpoint: Option<usize>,
    zip_limits: Option<ZipEndScanLimits>,
    memory: Option<&MemoryLease>,
    report_memory: Option<&mut MemoryLease>,
) -> io::Result<StreamSourceAnalysis> {
    if source_length >= options.limits.max_total_work_bytes {
        return png_work_omitted(
            reader,
            source_length,
            options,
            checkpoint,
            zip_limits,
            report_memory,
        );
    }
    let mut scan_options = options;
    // Reserve the worst-case PNG scan before the rolling scanner spends work
    scan_options.limits.max_total_work_bytes -= source_length;
    let mut reader = ScannedReader::new(
        reader,
        source_length,
        scan_options,
        checkpoint,
        zip_limits,
        report_memory,
    )?;
    // Keep chunk metadata within the caller's bounded input allowance
    let metadata_bytes = std::mem::size_of::<super::PngRangeChunk>().max(1);
    let limits = PngLimits {
        max_input_bytes: source_length,
        max_chunks: PngLimits::default()
            .max_chunks
            .min((options.limits.max_input_bytes / metadata_bytes).max(1)),
    };
    // Use a sibling lease for temporary PNG chunk metadata so early returns always release it
    let mut png_lease = memory
        .map(|lease| lease.try_sibling(0))
        .transpose()
        .map_err(io::Error::other)?;
    let result = if let Some(lease) = png_lease.as_mut() {
        super::parse_png_from_reader_with_memory(&mut reader, source_length, limits, lease)
    } else {
        super::parse_png_from_reader(&mut reader, source_length, limits)
    };
    let consumed = reader.scanned.read_bytes;
    // Unused PNG work remains available to later rolling windows
    reader.scanned.state.refund_work(source_length - consumed)?;
    let (png, omission) = match result {
        Ok(report) => {
            let length = report.bytes_after_iend_range.offset;
            let chunk_count = report.chunks.len();
            // Drop chunk metadata before the sibling lease is released on any path
            drop(report);
            drop(png_lease);
            if length != consumed {
                return Err(io::Error::other(
                    "PNG boundary differs from the consumed stream",
                ));
            }
            // Snapshot at IEND before the reader continues into trailing bytes
            (
                Some(StreamPngBoundary {
                    range: FileRange { offset: 0, length },
                    sha256: reader.scanned.hasher.current_digest(),
                    chunk_count,
                }),
                None,
            )
        }
        Err(super::PngReadError::Io(error)) => {
            drop(png_lease);
            return Err(error);
        }
        Err(super::PngReadError::Memory(error)) => {
            drop(png_lease);
            return Err(io::Error::other(error));
        }
        Err(super::PngReadError::Format(
            error @ (super::PngError::TooManyChunks { .. } | super::PngError::AllocationFailure),
        )) => {
            drop(png_lease);
            (None, Some(error.to_string()))
        }
        Err(super::PngReadError::Format(_)) => {
            drop(png_lease);
            (None, None)
        }
    };
    reader.drain_source()?;
    let (mut analysis, prefix_sha256, zip_observation) = reader.finish()?;
    analysis.work_bytes = analysis
        .work_bytes
        .checked_add(consumed)
        .ok_or_else(|| io::Error::other("PNG validation work overflows"))?;
    if let Some(reason) = omission {
        analysis
            .omissions
            .push(AnalysisOmission::SourceRangeValidationLimit {
                format: AnalysisFormat::Png,
                reason,
            });
    }
    Ok(StreamSourceAnalysis {
        analysis,
        png,
        prefix_sha256,
        zip_observation,
    })
}

fn png_work_omitted(
    reader: &mut impl Read,
    source_length: usize,
    options: ArtifactAnalysisOptions,
    checkpoint: Option<usize>,
    zip_limits: Option<ZipEndScanLimits>,
    report_memory: Option<&mut MemoryLease>,
) -> io::Result<StreamSourceAnalysis> {
    let mut reader = ScannedReader::new(
        reader,
        source_length,
        options,
        checkpoint,
        zip_limits,
        report_memory,
    )?;
    reader.drain_source()?;
    let (mut analysis, prefix_sha256, zip_observation) = reader.finish()?;
    analysis
        .omissions
        .push(AnalysisOmission::SourceRangeValidationLimit {
            format: AnalysisFormat::Png,
            reason: String::from("PNG validation exceeds the remaining byte-work limit"),
        });
    Ok(StreamSourceAnalysis {
        analysis,
        png: None,
        prefix_sha256,
        zip_observation,
    })
}

struct ScannedReader<'a, R> {
    inner: &'a mut R,
    scanned: RangeCollector<'a>,
}

impl<'a, R: Read> ScannedReader<'a, R> {
    fn new(
        reader: &'a mut R,
        source_length: usize,
        options: ArtifactAnalysisOptions,
        checkpoint: Option<usize>,
        zip_limits: Option<ZipEndScanLimits>,
        report_memory: Option<&'a mut MemoryLease>,
    ) -> io::Result<Self> {
        Ok(Self {
            inner: reader,
            scanned: RangeCollector::new(
                source_length,
                options,
                checkpoint,
                zip_limits,
                report_memory,
            )?,
        })
    }

    fn drain_source(&mut self) -> io::Result<()> {
        let capacity = (self.scanned.source_length - self.scanned.read_bytes).min(HASH_TAIL_BYTES);
        let mut buffer = Vec::new();
        buffer
            .try_reserve_exact(capacity)
            .map_err(io::Error::other)?;
        buffer.resize(capacity, 0);
        while self.scanned.read_bytes < self.scanned.source_length {
            let length = (self.scanned.source_length - self.scanned.read_bytes).min(buffer.len());
            let part = buffer
                .get_mut(..length)
                .ok_or_else(|| io::Error::other("source buffer length is invalid"))?;
            self.read_exact(part)?;
        }
        let mut extra = [0_u8; 1];
        if self.read(&mut extra)? != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "source length changed while it was read",
            ));
        }
        Ok(())
    }

    fn finish(self) -> io::Result<(ArtifactAnalysis, Option<String>, Option<ZipEndObservation>)> {
        self.scanned.finish()
    }
}

impl<R: Read> Read for ScannedReader<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.scanned.read_bytes == self.scanned.source_length {
            return self.inner.read(buffer);
        }
        let mut limit = (self.scanned.source_length - self.scanned.read_bytes).min(buffer.len());
        if !self.scanned.stopped {
            limit = limit.min(self.scanned.window_capacity - self.scanned.window.len());
        }
        let part = buffer
            .get_mut(..limit)
            .ok_or_else(|| io::Error::other("source buffer length is invalid"))?;
        let count = self.inner.read(part)?;
        self.scanned.accept(
            part.get(..count)
                .ok_or_else(|| io::Error::other("source read length is invalid"))?,
        )?;
        Ok(count)
    }
}

struct RangeCollector<'a> {
    state: RangeState<'a>,
    source_length: usize,
    read_bytes: usize,
    offset: usize,
    step: usize,
    window_capacity: usize,
    window: Vec<u8>,
    hasher: SourceHasher,
    stopped: bool,
}

impl<'a> RangeCollector<'a> {
    fn new(
        source_length: usize,
        options: ArtifactAnalysisOptions,
        checkpoint: Option<usize>,
        zip_limits: Option<ZipEndScanLimits>,
        report_memory: Option<&'a mut MemoryLease>,
    ) -> io::Result<Self> {
        // A full Case may leave no output space while the source still needs hashing
        let mut validation_limits = options.limits;
        validation_limits.max_total_output_bytes = validation_limits.max_total_output_bytes.max(1);
        super::analyzer::validate_limits(validation_limits)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        if options.limits.max_input_bytes < 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "range analysis needs at least two input bytes",
            ));
        }
        let step = (options.limits.max_input_bytes / 2).clamp(1, MAX_WINDOW_STEP_BYTES);
        let window_capacity = step
            .checked_mul(2)
            .ok_or_else(|| io::Error::other("range window length overflow"))?;
        let mut window = Vec::new();
        window
            .try_reserve_exact(window_capacity.min(source_length))
            .map_err(io::Error::other)?;
        Ok(Self {
            state: RangeState::new(options, source_length, report_memory),
            source_length,
            read_bytes: 0,
            offset: 0,
            step,
            window_capacity,
            window,
            hasher: SourceHasher::new(source_length, checkpoint, zip_limits)?,
            stopped: false,
        })
    }

    fn accept(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.hasher.accept(bytes)?;
        self.read_bytes += bytes.len();
        if self.stopped || bytes.is_empty() {
            return Ok(());
        }
        self.window.extend_from_slice(bytes);
        if self.window.len() == self.window_capacity {
            self.inspect_window()?;
        }
        Ok(())
    }

    fn inspect_window(&mut self) -> io::Result<()> {
        if !self.state.can_inspect(self.window.len()) {
            self.stopped = true;
            self.window.clear();
            return Ok(());
        }
        let window_end = self.offset + self.window.len();
        self.state
            .inspect_window(&self.window, self.offset, self.step)?;
        if window_end == self.source_length {
            // The final window already covered the remaining bytes through EOF
            self.window.clear();
            self.offset = self.source_length;
            return Ok(());
        }
        // The overlap gives boundary-spanning objects another complete window
        let consumed = self.step.min(self.window.len());
        self.window.copy_within(consumed.., 0);
        self.window.truncate(self.window.len() - consumed);
        self.offset += consumed;
        Ok(())
    }

    fn finish(
        mut self,
    ) -> io::Result<(ArtifactAnalysis, Option<String>, Option<ZipEndObservation>)> {
        while !self.stopped && !self.window.is_empty() {
            self.inspect_window()?;
        }
        let hashes = self.hasher.finish()?;
        Ok((
            self.state.finish(hashes.source_sha256, self.step),
            hashes.prefix_sha256,
            hashes.zip_observation,
        ))
    }
}

struct RangeState<'a> {
    options: ArtifactAnalysisOptions,
    source_length: usize,
    artifacts: Vec<AnalyzedArtifact>,
    output_bytes: usize,
    work_remaining: usize,
    signature_remaining: usize,
    attempts_remaining: usize,
    candidates_remaining: usize,
    scanned_end: usize,
    omitted_candidates: usize,
    zip_entry_count_limited: usize,
    signature_scans_omitted: usize,
    report_memory: Option<&'a mut MemoryLease>,
}

impl<'a> RangeState<'a> {
    fn refund_work(&mut self, bytes: usize) -> io::Result<()> {
        self.work_remaining = self
            .work_remaining
            .checked_add(bytes)
            .ok_or_else(|| io::Error::other("range work allowance overflows"))?;
        self.options.limits.max_total_work_bytes = self
            .options
            .limits
            .max_total_work_bytes
            .checked_add(bytes)
            .ok_or_else(|| io::Error::other("range work limit overflows"))?;
        Ok(())
    }

    const fn new(
        options: ArtifactAnalysisOptions,
        source_length: usize,
        report_memory: Option<&'a mut MemoryLease>,
    ) -> Self {
        let limits = options.limits;
        Self {
            options,
            source_length,
            artifacts: Vec::new(),
            output_bytes: 0,
            work_remaining: limits.max_total_work_bytes,
            signature_remaining: limits.max_signature_scan_bytes,
            attempts_remaining: limits.max_artifacts.saturating_mul(2),
            candidates_remaining: limits.max_artifacts.saturating_mul(2),
            scanned_end: 0,
            omitted_candidates: 0,
            zip_entry_count_limited: 0,
            signature_scans_omitted: 0,
            report_memory,
        }
    }

    const fn can_inspect(&self, length: usize) -> bool {
        length <= self.work_remaining
            && self.candidates_remaining > 0
            && self.attempts_remaining > 0
    }

    fn inspect_window(&mut self, window: &[u8], offset: usize, step: usize) -> io::Result<()> {
        self.work_remaining -= window.len();
        let mut png_limits = PngLimits::default();
        png_limits.max_input_bytes = png_limits.max_input_bytes.min(step);
        let mut zip_limits = ZipArtifactLimits::default();
        zip_limits.max_archive_bytes = zip_limits.max_archive_bytes.min(step);
        let limits = EmbeddedDiscoveryLimits {
            max_scan_bytes: window.len(),
            max_validation_attempts: self.attempts_remaining,
            max_candidates: self.candidates_remaining,
            png_limits,
            zip_limits,
            // Source-range analysis validates archive boundaries without expanding members
            max_zip_operation_expanded_bytes: 0,
        };
        let discovery = discover_embedded_objects_with_work(window, limits, self.work_remaining)
            .map_err(io::Error::other)?;
        let validation_work = discovery
            .validation_input_bytes
            .checked_add(discovery.zip_work_bytes)
            .ok_or_else(|| io::Error::other("range validation work overflow"))?;
        self.work_remaining = self
            .work_remaining
            .checked_sub(validation_work)
            .ok_or_else(|| io::Error::other("range validation exceeded its work budget"))?;
        self.attempts_remaining = self
            .attempts_remaining
            .checked_sub(discovery.validation_attempt_count)
            .ok_or_else(|| io::Error::other("range validation exceeded its attempt budget"))?;
        self.candidates_remaining = self
            .candidates_remaining
            .checked_sub(discovery.candidates.len())
            .ok_or_else(|| io::Error::other("range validation exceeded its candidate budget"))?;
        self.omitted_candidates = self
            .omitted_candidates
            .saturating_add(discovery.omissions.output_candidate_count)
            .saturating_add(discovery.omissions.unvalidated_candidate_count);
        self.zip_entry_count_limited = self
            .zip_entry_count_limited
            .saturating_add(discovery.omissions.zip_entry_count_limited);
        self.scanned_end = if offset + window.len() == self.source_length {
            self.source_length
        } else {
            offset + step.min(window.len())
        };

        for candidate in discovery.candidates {
            let Ok(evidence) = candidate.validation else {
                continue;
            };
            let end = candidate
                .range
                .offset
                .checked_add(candidate.range.length)
                .ok_or_else(|| io::Error::other("candidate range overflow"))?;
            let bytes = window
                .get(candidate.range.offset..end)
                .ok_or_else(|| io::Error::other("candidate range is outside its window"))?;
            let absolute = offset
                .checked_add(candidate.range.offset)
                .ok_or_else(|| io::Error::other("source range overflow"))?;
            self.retain(
                bytes,
                FileRange {
                    offset: absolute,
                    length: bytes.len(),
                },
                candidate.format,
                &evidence,
            )?;
        }
        Ok(())
    }

    fn retain(
        &mut self,
        bytes: &[u8],
        range: FileRange,
        format: EmbeddedFormat,
        evidence: &EmbeddedValidationEvidence,
    ) -> io::Result<()> {
        let origin = ArtifactOrigin::SourceRange { range, format };
        // Overlapping windows keep the same immutable bytes for an already observed range
        if self
            .artifacts
            .iter()
            .any(|artifact| artifact.origins.contains(&origin))
        {
            return Ok(());
        }
        let digest = match evidence {
            EmbeddedValidationEvidence::Zip { archive_sha256, .. } => archive_sha256.clone(),
            EmbeddedValidationEvidence::Png { .. } => crate::sha256(bytes),
        };
        // Equal bytes keep every distinct source range as separate evidence
        if let Some(index) = self
            .artifacts
            .iter()
            .position(|artifact| artifact.sha256 == digest && artifact.bytes == bytes)
        {
            self.add_existing_origin(index, origin)?;
            return Ok(());
        }
        if self.artifacts.len() >= self.options.limits.max_artifacts
            || bytes.len()
                > self
                    .options
                    .limits
                    .max_total_output_bytes
                    .saturating_sub(self.output_bytes)
        {
            self.omitted_candidates = self.omitted_candidates.saturating_add(1);
            return Ok(());
        }
        let (retained, origins) = self.prepare_retained(bytes, origin, digest.capacity())?;
        let signatures_scanned =
            bytes.len() <= self.work_remaining && bytes.len() <= self.signature_remaining;
        let signature_match_count = if signatures_scanned {
            self.work_remaining -= bytes.len();
            self.signature_remaining -= bytes.len();
            count_file_signature_matches(bytes)
        } else {
            self.signature_scans_omitted += 1;
            0
        };
        self.output_bytes += bytes.len();
        self.artifacts.push(AnalyzedArtifact {
            index: self.artifacts.len(),
            origins,
            sha256: digest,
            signature_match_count,
            signatures_scanned,
            validation: validation_summary(bytes.len(), evidence),
            bytes: retained,
        });
        Ok(())
    }

    fn prepare_retained(
        &mut self,
        bytes: &[u8],
        origin: ArtifactOrigin,
        digest_capacity: usize,
    ) -> io::Result<(Vec<u8>, Vec<ArtifactOrigin>)> {
        // Admit vector growth and retained copies while charging reallocation overlap
        let required_artifacts = self
            .artifacts
            .len()
            .checked_add(1)
            .ok_or_else(|| io::Error::other("range artifact count overflows"))?;
        let mut origins = Vec::new();
        let retained = if let Some(lease) = self.report_memory.as_deref_mut() {
            lease
                .reserve_usize(digest_capacity)
                .map_err(map_lease_error)?;
            let retained = lease::copy_bytes(bytes, lease).map_err(map_lease_error)?;
            lease
                .grow_vec(&mut self.artifacts, required_artifacts)
                .map_err(map_lease_error)?;
            lease
                .grow_vec_exact(&mut origins, 1)
                .map_err(map_lease_error)?;
            retained
        } else {
            let mut retained = Vec::new();
            retained
                .try_reserve_exact(bytes.len())
                .map_err(io::Error::other)?;
            retained.extend_from_slice(bytes);
            self.artifacts.try_reserve(1).map_err(io::Error::other)?;
            origins.try_reserve_exact(1).map_err(io::Error::other)?;
            retained
        };
        origins.push(origin);
        Ok((retained, origins))
    }

    fn add_existing_origin(&mut self, index: usize, origin: ArtifactOrigin) -> io::Result<()> {
        let existing = self
            .artifacts
            .get_mut(index)
            .ok_or_else(|| io::Error::other("range artifact is missing"))?;
        if existing.origins.contains(&origin) {
            return Ok(());
        }
        if existing.origins.len() >= self.options.limits.max_artifacts {
            self.omitted_candidates = self.omitted_candidates.saturating_add(1);
            return Ok(());
        }
        let required = existing
            .origins
            .len()
            .checked_add(1)
            .ok_or_else(|| io::Error::other("range origin count overflows"))?;
        if let Some(lease) = self.report_memory.as_deref_mut() {
            lease
                .grow_vec(&mut existing.origins, required)
                .map_err(map_lease_error)?;
        } else {
            existing.origins.try_reserve(1).map_err(io::Error::other)?;
        }
        existing.origins.push(origin);
        Ok(())
    }

    fn finish(self, source_sha256: String, step: usize) -> ArtifactAnalysis {
        // A stopped scan cannot claim complete coverage for the remaining source
        let uncovered_range = (self.scanned_end < self.source_length).then(|| FileRange {
            offset: self.scanned_end,
            length: self.source_length - self.scanned_end,
        });
        ArtifactAnalysis {
            source_sha256,
            source_length: self.source_length,
            artifacts: self.artifacts,
            status: AnalysisStatus::Partial,
            omissions: vec![AnalysisOmission::SourceRangeCoverage {
                max_object_bytes: step,
                omitted_candidates: self.omitted_candidates,
                zip_entry_count_limited: self.zip_entry_count_limited,
                signature_scans_omitted: self.signature_scans_omitted,
                uncovered_range,
            }],
            region_transform_reports: Vec::new(),
            work_bytes: self.options.limits.max_total_work_bytes - self.work_remaining,
            zip_expanded_work_bytes: 0,
        }
    }
}

fn map_lease_error(error: LeaseAllocError) -> io::Error {
    match error {
        LeaseAllocError::Memory(error) => io::Error::other(error),
        LeaseAllocError::Overflow => io::Error::other("range report memory overflows"),
        LeaseAllocError::Allocation => io::Error::other("range report memory allocation failed"),
    }
}

const fn validation_summary(
    length: usize,
    evidence: &EmbeddedValidationEvidence,
) -> ValidationSummary {
    let (format, boundary, structure_count) = match evidence {
        EmbeddedValidationEvidence::Png { chunk_count, .. } => {
            (AnalysisFormat::Png, AnalysisBoundary::PngIend, *chunk_count)
        }
        EmbeddedValidationEvidence::Zip { entry_count, .. } => (
            AnalysisFormat::Zip,
            AnalysisBoundary::ZipEndRecord,
            *entry_count,
        ),
    };
    ValidationSummary {
        state: ArtifactValidationState::Validated,
        format: Some(format),
        boundary: Some(boundary),
        range: Some(FileRange { offset: 0, length }),
        structure_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::job::{MemoryBudget, MemoryClass};
    use std::error::Error;
    use std::io::Cursor;

    type TestResult = Result<(), Box<dyn Error>>;

    const NO_ZIP_SCAN: ZipEndScanLimits = ZipEndScanLimits {
        max_scan_bytes: 0,
        max_candidates: 0,
    };

    fn minimal_png() -> Vec<u8> {
        let mut out = super::super::PNG_SIGNATURE.to_vec();
        let mut ihdr = [0_u8; 13];
        if let Some(slot) = ihdr.get_mut(3) {
            *slot = 1;
        }
        if let Some(slot) = ihdr.get_mut(7) {
            *slot = 1;
        }
        if let Some(slot) = ihdr.get_mut(8) {
            *slot = 8;
        }
        if let Some(slot) = ihdr.get_mut(9) {
            *slot = 2;
        }
        push_chunk(&mut out, *b"IHDR", &ihdr);
        push_chunk(&mut out, *b"IEND", &[]);
        out
    }

    fn push_chunk(out: &mut Vec<u8>, kind: [u8; 4], payload: &[u8]) {
        let len = u32::try_from(payload.len()).unwrap_or(0);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&kind);
        out.extend_from_slice(payload);
        let mut crc = crc32fast::Hasher::new();
        crc.update(&kind);
        crc.update(payload);
        out.extend_from_slice(&crc.finalize().to_be_bytes());
    }

    struct FailingAfterReader<'a> {
        bytes: &'a [u8],
        pos: usize,
        fail_at: usize,
    }

    impl Read for FailingAfterReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.fail_at {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "injected read error",
                ));
            }
            let avail = (self.fail_at - self.pos).min(buf.len());
            let src = self
                .bytes
                .get(self.pos..self.pos + avail)
                .ok_or_else(|| io::Error::other("fixture out of range"))?;
            let dst = buf
                .get_mut(..avail)
                .ok_or_else(|| io::Error::other("buffer out of range"))?;
            dst.copy_from_slice(src);
            self.pos += avail;
            Ok(avail)
        }
    }

    #[test]
    fn report_lease_rolls_back_on_error_after_retaining_artifact() -> TestResult {
        let png = minimal_png();
        // Place a valid PNG in the first full window, then fail reading the second window
        let mut source = vec![0_u8; 1024];
        source
            .get_mut(0..png.len())
            .ok_or("PNG exceeds fixture")?
            .copy_from_slice(&png);
        let mut opts = ArtifactAnalysisOptions::default();
        opts.limits.max_input_bytes = 512;
        opts.limits.max_total_output_bytes = 4096;
        opts.limits.max_total_work_bytes = 32_768;
        opts.limits.max_artifacts = 16;

        let budget = MemoryBudget::new(64 * 1024);
        let mut png_mem = budget.try_reserve(MemoryClass::Executor, 13)?;
        let mut report_mem = budget.try_reserve(MemoryClass::Executor, 29)?;
        let mut reader = FailingAfterReader {
            bytes: &source,
            pos: 0,
            fail_at: 600,
        };
        let err = analyze_artifacts_observing_zip_ends(
            &mut reader,
            source.len(),
            opts,
            None,
            false,
            NO_ZIP_SCAN,
            Some(StreamMemory {
                png_metadata: &mut png_mem,
                report: &mut report_mem,
            }),
        )
        .err()
        .ok_or("expected injected I/O failure")?;
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(
            (
                png_mem.bytes(),
                report_mem.bytes(),
                budget.snapshot()?.used_bytes
            ),
            (13, 29, 42)
        );
        // Peak confirms the PNG was retained and charged before rollback
        assert!(budget.snapshot()?.peak_bytes > 42);
        Ok(())
    }

    #[test]
    fn final_rolling_window_does_not_double_scan_eof_suffix() -> TestResult {
        // step = 128, window_capacity = 256; test both step < len < 2*step and len == 2*step
        for source_len in [200_usize, 256] {
            let bytes = vec![0_u8; source_len];
            let mut opts = ArtifactAnalysisOptions::default();
            opts.limits.max_input_bytes = 256;
            opts.limits.max_total_output_bytes = 1024;
            // Exact single-pass work allowance: double-scanning would exhaust work and emit uncovered_range
            opts.limits.max_total_work_bytes = source_len;
            opts.limits.max_artifacts = 8;

            let report =
                analyze_artifacts_from_reader(&mut Cursor::new(&bytes), bytes.len(), opts)?;
            assert_eq!(report.work_bytes, source_len);
            assert!(report.omissions.iter().any(|omission| matches!(
                omission,
                AnalysisOmission::SourceRangeCoverage {
                    uncovered_range: None,
                    ..
                }
            )));
        }
        Ok(())
    }
}
