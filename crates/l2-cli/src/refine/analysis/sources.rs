//! Evidence-case assembly, retained source/artifact records, and memory-lease transfers

use super::super::{
    analysis_memory,
    file_artifact::{DerivedArtifact, FileArtifact},
    input::{AdmittedPngBoundary, LoadedSource, ReadOmission},
    invalid_input,
    output::{ArtifactRecord, SourceRecord},
};
use super::{
    SourceReport, analysis_reason,
    coverage::{RegionOmissions, ZipCoverage},
};
use crate::workbench::artifact_export::AnalyzerValidationReceipt;
use l2_workbench::{
    artifact::{
        AnalysisOmission, AnalysisStatus, AnalyzedArtifact, ArtifactValidationState, FileRange,
        StreamPngBoundary, zip::ZipArtifactReport,
    },
    derivation::StreamReceipt,
    evidence::{Case, MAX_NODES, SourceRange},
    job::{MemoryBudget, MemoryClass, MemoryLease},
};
use serde_json::json;
use std::{error::Error, ops::Deref};

pub(in crate::refine) struct AnalyzedSources {
    pub(in crate::refine) case: Case,
    pub(in crate::refine) source_records: Vec<SourceRecord>,
    pub(in crate::refine) artifact_records: Vec<ArtifactRecord>,
    pub(in crate::refine) file_artifacts: Vec<FileArtifact>,
    pub(in crate::refine) complete: bool,
    pub(in crate::refine) _source_records_memory: MemoryLease,
    memory: MemoryBudget,
    // Retained metadata vectors drop before this shared charge
    retained_memory: MemoryLease,
}

pub(in crate::refine) struct AnalyzerValidationReceipts<'a> {
    receipts: Vec<AnalyzerValidationReceipt<'a>>,
    // The vector drops before its shared memory charge
    _memory: MemoryLease,
}

impl<'a> Deref for AnalyzerValidationReceipts<'a> {
    type Target = [AnalyzerValidationReceipt<'a>];

    fn deref(&self) -> &Self::Target {
        &self.receipts
    }
}

impl AnalyzedSources {
    pub(in crate::refine) fn new(
        case_blob_limit: usize,
        source_count: usize,
        memory: &MemoryBudget,
    ) -> Result<Self, Box<dyn Error>> {
        let mut source_records_memory = memory.try_reserve(MemoryClass::Executor, 0)?;
        let mut source_records = Vec::new();
        analysis_memory::grow_vec_exact(
            &mut source_records,
            &mut source_records_memory,
            source_count,
        )?;
        Ok(Self {
            case: Case::with_blob_limit_and_memory_budget(case_blob_limit, memory)?,
            source_records,
            artifact_records: Vec::new(),
            file_artifacts: Vec::new(),
            complete: true,
            _source_records_memory: source_records_memory,
            memory: memory.clone(),
            retained_memory: memory.try_reserve(MemoryClass::Executor, 0)?,
        })
    }

    fn push_file_artifact(&mut self, file: FileArtifact) -> Result<(), Box<dyn Error>> {
        analysis_memory::grow_vec(&mut self.file_artifacts, &mut self.retained_memory, 1)?;
        self.file_artifacts.push(file);
        Ok(())
    }

    pub(super) fn append_file_archive(
        &mut self,
        source_index: usize,
        artifact_index: usize,
        source: &LoadedSource,
        source_sha256: &str,
        archive: &ZipArtifactReport,
    ) -> Result<(), Box<dyn Error>> {
        let range = FileRange {
            offset: 0,
            length: archive.archive_size,
        };
        let node_id =
            self.append_file_node(source_index, artifact_index, source, source_sha256, range)?;
        let file = FileArtifact::zip(
            node_id,
            source_index,
            artifact_index,
            archive.archive_size,
            &archive.archive_sha256,
            archive.entry_count,
            &self.memory,
        )?;
        self.push_file_artifact(file)
    }

    fn append_stream_file(
        &mut self,
        source_index: usize,
        artifact_index: usize,
        source: &LoadedSource,
        source_sha256: &str,
        derived: DerivedArtifact,
        build: impl FnOnce(u64, DerivedArtifact) -> Result<FileArtifact, Box<dyn Error>>,
    ) -> Result<(), Box<dyn Error>> {
        let node_id = self.append_stream_node(
            source_index,
            artifact_index,
            source,
            source_sha256,
            &derived.file.steps,
        )?;
        let file = build(node_id, derived)?;
        self.push_file_artifact(file)
    }

    pub(in crate::refine) fn append_stream_archive(
        &mut self,
        source_index: usize,
        artifact_index: usize,
        source: &LoadedSource,
        source_sha256: &str,
        archive: &ZipArtifactReport,
        derived: DerivedArtifact,
    ) -> Result<(), Box<dyn Error>> {
        self.append_stream_file(
            source_index,
            artifact_index,
            source,
            source_sha256,
            derived,
            |node_id, derived| {
                FileArtifact::derived_zip(
                    node_id,
                    source_index,
                    artifact_index,
                    archive,
                    source.length(),
                    derived,
                )
            },
        )
    }

    pub(in crate::refine) fn append_stream_png(
        &mut self,
        source_index: usize,
        artifact_index: usize,
        source: &LoadedSource,
        source_sha256: &str,
        boundary: StreamPngBoundary,
        derived: DerivedArtifact,
    ) -> Result<(), Box<dyn Error>> {
        self.append_stream_file(
            source_index,
            artifact_index,
            source,
            source_sha256,
            derived,
            |node_id, derived| {
                FileArtifact::derived_png(
                    node_id,
                    source_index,
                    artifact_index,
                    boundary,
                    source.length(),
                    derived,
                )
            },
        )
    }

    pub(in crate::refine) fn append_stream_ranges(
        &mut self,
        source_index: usize,
        artifact_index: usize,
        source: &LoadedSource,
        source_sha256: &str,
        artifact: &AnalyzedArtifact,
        derived: DerivedArtifact,
    ) -> Result<(), Box<dyn Error>> {
        self.append_stream_file(
            source_index,
            artifact_index,
            source,
            source_sha256,
            derived,
            |node_id, derived| {
                FileArtifact::derived_ranges(
                    node_id,
                    source_index,
                    artifact_index,
                    source.length(),
                    artifact,
                    derived,
                )
            },
        )
    }

    fn append_source_artifact_node(
        &mut self,
        source_index: usize,
        source: &LoadedSource,
        sha256: &str,
        kind: &str,
        range: (u64, u64),
        details: serde_json::Value,
    ) -> Result<u64, Box<dyn Error>> {
        let source_length = u64::try_from(source.length())?;
        let source_id = self.case.add_source(
            &format!("refine-source-{source_index}"),
            "file",
            source_length,
            sha256,
            None,
        )?;
        Ok(self.case.add_node(
            kind,
            None,
            vec![SourceRange {
                source: source_id,
                packet: None,
                offset: range.0,
                length: range.1,
            }],
            details,
        )?)
    }

    fn append_stream_node(
        &mut self,
        source_index: usize,
        artifact_index: usize,
        source: &LoadedSource,
        source_sha256: &str,
        steps: &[StreamReceipt],
    ) -> Result<u64, Box<dyn Error>> {
        let length = u64::try_from(source.length())?;
        self.append_source_artifact_node(
            source_index,
            source,
            source_sha256,
            "stream_transformation_artifact",
            (0, length),
            json!({"source_index":source_index,"artifact_index":artifact_index,"steps": steps}),
        )
    }

    pub(super) fn append_file_png(
        &mut self,
        source_index: usize,
        artifact_index: usize,
        source: &LoadedSource,
        source_sha256: &str,
        boundary: AdmittedPngBoundary,
    ) -> Result<(), Box<dyn Error>> {
        let node_id = self.append_file_node(
            source_index,
            artifact_index,
            source,
            source_sha256,
            boundary.boundary.range,
        )?;
        let file = FileArtifact::png(node_id, source_index, artifact_index, boundary)?;
        self.push_file_artifact(file)
    }

    fn append_file_node(
        &mut self,
        source_index: usize,
        artifact_index: usize,
        source: &LoadedSource,
        sha256: &str,
        range: FileRange,
    ) -> Result<u64, Box<dyn Error>> {
        self.append_source_artifact_node(
            source_index,
            source,
            sha256,
            "file_range_artifact",
            (u64::try_from(range.offset)?, u64::try_from(range.length)?),
            json!({"source_index":source_index,"artifact_index":artifact_index}),
        )
    }

    pub(in crate::refine) fn analyzer_validation_receipts(
        &self,
    ) -> Result<AnalyzerValidationReceipts<'_>, Box<dyn Error>> {
        let mut memory = self.memory.try_reserve(MemoryClass::Publication, 0)?;
        let mut receipts = Vec::new();
        // append_artifacts adds each node's origins together in increasing node order
        for group in self
            .artifact_records
            .chunk_by(|left, right| left.node_id == right.node_id)
        {
            let Some(artifact) = group
                .iter()
                .find(|artifact| artifact.validation.state == ArtifactValidationState::Validated)
            else {
                continue;
            };
            analysis_memory::grow_vec(&mut receipts, &mut memory, 1)?;
            receipts.push(AnalyzerValidationReceipt::new(
                artifact.node_id,
                &artifact.sha256,
                artifact.byte_length,
                artifact.validation,
            ));
        }
        Ok(AnalyzerValidationReceipts {
            receipts,
            _memory: memory,
        })
    }

    pub(super) fn append_skipped_source(
        &mut self,
        source: &LoadedSource,
        omission: ReadOmission,
        memory: &MemoryBudget,
    ) -> Result<(), Box<dyn Error>> {
        let mut lease = memory.try_reserve(MemoryClass::Executor, 0)?;
        let mut omissions = Vec::new();
        analysis_memory::reserve_omission(&mut omissions, &mut lease)?;
        omissions.push(AnalysisOmission::SourceReadLimit {
            length: u64::try_from(omission.length)?,
            required: omission.required,
            remaining: omission.remaining,
            maximum: omission.maximum,
        });
        let label = analysis_memory::copy_message(&source.label, &mut lease)?;
        let reason =
            analysis_memory::copy_message("source read limit prevented analysis", &mut lease)?;
        self.complete = false;
        self.source_records.push(SourceRecord {
            label,
            sha256: None,
            byte_length: omission.length,
            zip_coverage: None,
            region_search_omissions: None,
            status: AnalysisStatus::Partial,
            omissions,
            work_bytes_charged: None,
            zip_expanded_work_bytes_charged: None,
            reason: Some(reason),
            omission_memory: lease,
        });
        Ok(())
    }

    pub(super) fn append_source(
        &mut self,
        source_index: usize,
        source: &LoadedSource,
        mut source_report: SourceReport,
        memory: &MemoryBudget,
    ) -> Result<(), Box<dyn Error>> {
        // Member origins move into the evidence Case below. Count the distinct
        // directory entries before identical payloads are coalesced for publication
        let zip_coverage =
            ZipCoverage::for_source(&source_report.report, &self.file_artifacts, source_index)?;
        self.append_artifacts(source_index, &mut source_report)?;
        let report = &source_report.report;
        if source_report.omission_memory.is_none() {
            let bytes = u64::try_from(analysis_memory::omissions_owned_bytes(&report.omissions)?)?;
            let lease = if let Some(report_memory) = &mut source_report.report_memory {
                report_memory
                    .split_off(bytes)
                    .ok_or("omission charge is missing from the report")?
            } else {
                let mut lease = memory.try_reserve(MemoryClass::Executor, 0)?;
                analysis_memory::charge_existing_omissions(&report.omissions, &mut lease)?;
                lease
            };
            source_report.omission_memory = Some(lease);
        }
        let omission_memory = source_report
            .omission_memory
            .as_mut()
            .ok_or("source omission memory is missing")?;
        let label = analysis_memory::copy_message(&source.label, omission_memory)?;
        let sha256 = analysis_memory::copy_message(&report.source_sha256, omission_memory)?;
        // The fixed scratch bound covers the short formatted reason during construction
        let reason_scratch = memory.try_reserve(MemoryClass::Executor, 1024)?;
        let region_search_omissions = RegionOmissions::for_source(report)?;
        let reason = analysis_reason(report, region_search_omissions);
        if let Some(reason) = &reason {
            analysis_memory::charge(omission_memory, reason.capacity())?;
        }
        drop(reason_scratch);
        self.complete &= report.status == AnalysisStatus::Complete;
        let retained = analysis_memory::omissions_owned_bytes(&report.omissions)?
            .checked_add(label.capacity())
            .and_then(|bytes| bytes.checked_add(sha256.capacity()))
            .and_then(|bytes| bytes.checked_add(reason.as_ref().map_or(0, String::capacity)))
            .ok_or("source record memory overflows")?;
        let omission_memory = source_report
            .omission_memory
            .take()
            .ok_or("source omission memory is missing")?;
        self.source_records.push(SourceRecord {
            label,
            sha256: Some(sha256),
            byte_length: report.source_length,
            status: report.status,
            zip_coverage,
            region_search_omissions,
            work_bytes_charged: Some(report.work_bytes),
            zip_expanded_work_bytes_charged: Some(report.zip_expanded_work_bytes),
            omissions: std::mem::take(&mut source_report.report.omissions),
            reason,
            omission_memory,
        });
        // The report's buffers are gone before returning unused child-analysis credit
        drop(source_report);
        let record = self
            .source_records
            .last_mut()
            .ok_or("source record is missing")?;
        if record.omission_memory.bytes() < u64::try_from(retained)? {
            return Err("source record memory charge is incomplete".into());
        }
        record
            .omission_memory
            .try_resize(u64::try_from(retained)?)?;
        Ok(())
    }

    pub(super) fn append_artifacts(
        &mut self,
        source_index: usize,
        source_report: &mut SourceReport,
    ) -> Result<(), Box<dyn Error>> {
        let protected = u64::try_from(analysis_memory::omissions_owned_bytes(
            &source_report.report.omissions,
        )?)?;
        let artifacts = std::mem::take(&mut source_report.report.artifacts);
        let origin_count = artifacts
            .iter()
            .try_fold(0_usize, |count, artifact| {
                count.checked_add(artifact.origins.len())
            })
            .ok_or_else(|| invalid_input("artifact origin count overflows"))?;
        if origin_count > MAX_NODES.saturating_sub(self.artifact_records.len()) {
            return Err(invalid_input(
                "refined output exceeds the provenance record limit",
            ));
        }
        analysis_memory::grow_vec(
            &mut self.artifact_records,
            &mut self.retained_memory,
            origin_count,
        )?;
        for artifact in artifacts {
            if self.case.nodes().len() >= MAX_NODES {
                return Err(invalid_input(
                    "refined output exceeds the evidence node limit",
                ));
            }
            let node_id = self.case.add_bytes_node(
                "record_object",
                &artifact.bytes,
                Vec::new(),
                json!({"source_index":source_index,"artifact_index":artifact.index}),
            )?;
            let origin_total = artifact.origins.len();
            let mut digest = Some(artifact.sha256);
            for (index, origin) in artifact.origins.into_iter().enumerate() {
                let mut transferred = origin
                    .owned_heap_bytes()
                    .ok_or("artifact origin size overflows")?;
                let sha256 = if index + 1 == origin_total {
                    let value = digest.take().ok_or("artifact digest is missing")?;
                    transferred = transferred
                        .checked_add(value.capacity())
                        .ok_or("artifact metadata size overflows")?;
                    value
                } else {
                    analysis_memory::copy_message(
                        digest.as_deref().ok_or("artifact digest is missing")?,
                        &mut self.retained_memory,
                    )?
                };
                transfer_report_memory(
                    source_report,
                    &mut self.retained_memory,
                    transferred,
                    protected,
                )?;
                self.artifact_records.push(ArtifactRecord {
                    node_id,
                    source_index,
                    artifact_index: artifact.index,
                    origin,
                    sha256,
                    byte_length: artifact.bytes.len(),
                    validation: artifact.validation,
                    signature_match_count: artifact.signature_match_count,
                });
            }
        }
        Ok(())
    }
}

fn transfer_report_memory(
    report: &mut SourceReport,
    target: &mut MemoryLease,
    bytes: usize,
    protected: u64,
) -> Result<(), Box<dyn Error>> {
    let mut remaining = u64::try_from(bytes)?;
    let omissions_separate = report.omission_memory.is_some();
    if let Some(source) = &mut report.report_memory {
        let keep = if omissions_separate { 0 } else { protected };
        remaining -= transfer_lease(source, target, remaining, keep)?;
    }
    if let Some(source) = &mut report.omission_memory {
        remaining -= transfer_lease(source, target, remaining, protected)?;
    }
    if remaining != 0 {
        return Err("artifact metadata charge is missing from the report".into());
    }
    Ok(())
}

fn transfer_lease(
    source: &mut MemoryLease,
    target: &mut MemoryLease,
    requested: u64,
    keep: u64,
) -> Result<u64, Box<dyn Error>> {
    let available = source
        .bytes()
        .checked_sub(keep)
        .ok_or("report omission charge is incomplete")?;
    let amount = available.min(requested);
    let part = source
        .split_off(amount)
        .ok_or("report metadata charge is missing")?;
    if let Err(part) = target.try_absorb(part) {
        source
            .try_absorb(part)
            .map_err(|_| "split charge could not be restored")?;
        return Err("report metadata memory scope differs from its owner".into());
    }
    Ok(amount)
}
