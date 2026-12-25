//! Rolling window discovery state, deduplicated artifact retention, and report assembly

use crate::artifact::{
    AnalysisBoundary, AnalysisFormat, AnalysisOmission, AnalysisStatus, AnalyzedArtifact,
    ArtifactAnalysis, ArtifactAnalysisOptions, ArtifactOrigin, ArtifactValidationState,
    EmbeddedDiscoveryLimits, EmbeddedFormat, EmbeddedValidationEvidence, FileRange, PngLimits,
    ValidationSummary, discover_embedded_objects_with_work, lease,
    signatures::count_file_signature_matches, zip::ZipArtifactLimits,
};
use crate::job::{LeaseAllocError, MemoryLease};
use std::io;

pub(super) struct RangeState<'a> {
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
    pub(super) fn refund_work(&mut self, bytes: usize) -> io::Result<()> {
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

    pub(super) const fn new(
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

    pub(super) const fn can_inspect(&self, length: usize) -> bool {
        length <= self.work_remaining
            && self.candidates_remaining > 0
            && self.attempts_remaining > 0
    }

    pub(super) fn inspect_window(
        &mut self,
        window: &[u8],
        offset: usize,
        step: usize,
    ) -> io::Result<()> {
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

    pub(super) fn finish(self, source_sha256: String, step: usize) -> ArtifactAnalysis {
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
