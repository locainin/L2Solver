//! Streaming source reader, PNG pass integration, and rolling window collector

use super::state::RangeState;
use crate::artifact::{
    AnalysisFormat, AnalysisOmission, ArtifactAnalysis, ArtifactAnalysisOptions, FileRange,
    PngError, PngLimits, PngRangeChunk, PngReadError, ZipEndObservation, ZipEndScanLimits,
    analyzer, parse_png_from_reader, parse_png_from_reader_with_memory, source_hash::SourceHasher,
};
use crate::job::MemoryLease;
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
    let metadata_bytes = std::mem::size_of::<PngRangeChunk>().max(1);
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
        parse_png_from_reader_with_memory(&mut reader, source_length, limits, lease)
    } else {
        parse_png_from_reader(&mut reader, source_length, limits)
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
        Err(PngReadError::Io(error)) => {
            drop(png_lease);
            return Err(error);
        }
        Err(PngReadError::Memory(error)) => {
            drop(png_lease);
            return Err(io::Error::other(error));
        }
        Err(PngReadError::Format(
            error @ (PngError::TooManyChunks { .. } | PngError::AllocationFailure),
        )) => {
            drop(png_lease);
            (None, Some(error.to_string()))
        }
        Err(PngReadError::Format(_)) => {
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
        analyzer::validate_limits(validation_limits)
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
