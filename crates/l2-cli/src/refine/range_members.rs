//! Merge bounded ZIP member analysis into the source's existing artifact report

use l2_workbench::artifact::{
    AnalysisFormat, AnalysisOmission, AnalysisStage, AnalyzedArtifact, ArtifactAnalysis,
    ArtifactAnalysisOptions, ArtifactOrigin, ArtifactValidationState, FileRange, ValidationSummary,
    analyze_artifacts_with_memory, archive_member_origin, source_archive_member_origin,
    zip::{
        ZipArtifactEntry, ZipArtifactEntryMetadata, ZipArtifactOmissionReason, ZipArtifactReport,
    },
};
use l2_workbench::job::MemoryLease;
use std::{error::Error, io};

pub(super) fn append_members(
    report: &mut ArtifactAnalysis,
    archive: ZipArtifactReport,
    parent_index: usize,
    options: ArtifactAnalysisOptions,
    omission_memory: &mut MemoryLease,
) -> Result<(), Box<dyn Error>> {
    append_archive_entries(
        report,
        archive.entries,
        archive.archive_size,
        ArchiveParent::Artifact(parent_index),
        options,
        omission_memory,
    )
}

pub(super) fn append_source_members(
    report: &mut ArtifactAnalysis,
    archive: ZipArtifactReport,
    options: ArtifactAnalysisOptions,
    omission_memory: &mut MemoryLease,
) -> Result<(), Box<dyn Error>> {
    let ZipArtifactReport {
        archive_sha256,
        archive_size,
        entries,
        ..
    } = archive;
    append_archive_entries(
        report,
        entries,
        archive_size,
        ArchiveParent::Source(&archive_sha256),
        options,
        omission_memory,
    )
}

#[derive(Clone, Copy)]
enum ArchiveParent<'a> {
    Artifact(usize),
    Source(&'a str),
}

pub(super) fn retained_output_bytes(report: &ArtifactAnalysis) -> Result<usize, Box<dyn Error>> {
    report
        .artifacts
        .iter()
        .try_fold(0_usize, |sum, artifact| {
            sum.checked_add(artifact.bytes.len())
        })
        .ok_or_else(|| "retained artifact output overflows".into())
}

fn append_archive_entries(
    report: &mut ArtifactAnalysis,
    entries: Vec<ZipArtifactEntry>,
    archive_length: usize,
    parent: ArchiveParent<'_>,
    options: ArtifactAnalysisOptions,
    omission_memory: &mut MemoryLease,
) -> Result<(), Box<dyn Error>> {
    let used_output = retained_output_bytes(report)?;
    let signature_used = report
        .artifacts
        .iter()
        .filter(|artifact| artifact.signatures_scanned)
        .try_fold(0_usize, |sum, artifact| {
            sum.checked_add(artifact.bytes.len())
        })
        .ok_or("signature work overflows")?;
    let zip_used = report.zip_expanded_work_bytes;
    let next_index = match parent {
        ArchiveParent::Artifact(index) => index.checked_add(1).ok_or("artifact index overflows")?,
        ArchiveParent::Source(_) => report
            .artifacts
            .iter()
            .map(|artifact| artifact.index)
            .max()
            .map_or(Some(0), |index| index.checked_add(1))
            .ok_or("artifact index overflows")?,
    };
    let mut merger = MemberMerger {
        report,
        omission_memory,
        options,
        parent,
        archive_length,
        next_index,
        used_output,
        zip_remaining: options
            .limits
            .max_zip_expanded_bytes
            .saturating_sub(zip_used),
        signature_remaining: options
            .limits
            .max_signature_scan_bytes
            .saturating_sub(signature_used),
    };
    for entry in entries {
        merger.append(entry)?;
    }
    Ok(())
}

struct MemberMerger<'a> {
    report: &'a mut ArtifactAnalysis,
    omission_memory: &'a mut MemoryLease,
    options: ArtifactAnalysisOptions,
    parent: ArchiveParent<'a>,
    archive_length: usize,
    next_index: usize,
    used_output: usize,
    zip_remaining: usize,
    signature_remaining: usize,
}

impl MemberMerger<'_> {
    fn append(&mut self, entry: ZipArtifactEntry) -> Result<(), Box<dyn Error>> {
        if let Some(reason) = entry.omission {
            self.push_omission(self.parser_omission(entry.metadata.index, reason))?;
        }
        let Some(bytes) = entry.content else {
            return Ok(());
        };
        let remaining_output = self
            .options
            .limits
            .max_total_output_bytes
            .saturating_sub(self.used_output);
        let parent_count = usize::from(matches!(self.parent, ArchiveParent::Artifact(_)));
        let remaining_count = self
            .options
            .limits
            .max_artifacts
            .saturating_sub(self.report.artifacts.len().saturating_add(parent_count));
        if remaining_count == 0 {
            self.push_omission(AnalysisOmission::ArtifactLimit {
                maximum: self.options.limits.max_artifacts,
            })?;
            return Ok(());
        }
        // Zero-byte members still cannot enter child analysis when remaining_output is zero
        if remaining_output == 0 || bytes.len() > remaining_output {
            self.push_omission(self.output_omission(
                entry.metadata.index,
                bytes.len(),
                remaining_output,
            ))?;
            return Ok(());
        }
        let identity_work = bytes
            .len()
            .checked_add(entry.metadata.raw_name.len())
            .ok_or("member identity work overflows")?;
        let remaining_work = self
            .options
            .limits
            .max_total_work_bytes
            .saturating_sub(self.report.work_bytes);
        if identity_work > remaining_work {
            return self.push_omission(self.work_omission(
                entry.metadata.index,
                identity_work,
                remaining_work,
            ));
        }
        // Both the member and its original name receive exact identities
        self.report.work_bytes += entry.metadata.raw_name.len();
        let origin = self.member_origin(&entry.metadata)?;
        if self.options.limits.max_depth == 0
            || bytes.len() > self.options.limits.max_input_bytes
            || self.signature_remaining == 0
        {
            return self.append_unanalyzed(bytes, origin);
        }
        self.append_analyzed(
            &bytes,
            origin,
            entry.metadata.index,
            remaining_count,
            remaining_output,
        )
    }

    fn append_analyzed(
        &mut self,
        bytes: &[u8],
        origin: ArtifactOrigin,
        entry_index: usize,
        remaining_count: usize,
        remaining_output: usize,
    ) -> Result<(), Box<dyn Error>> {
        let mut child_options = self.options;
        child_options.limits.max_artifacts = remaining_count;
        child_options.limits.max_total_output_bytes = remaining_output;
        let remaining_work = self
            .options
            .limits
            .max_total_work_bytes
            .saturating_sub(self.report.work_bytes);
        // The analyzer hashes the exact member once before inspecting it
        self.report.work_bytes += bytes.len();
        child_options.limits.max_total_work_bytes = remaining_work - bytes.len();
        child_options.limits.max_zip_expanded_bytes = self.zip_remaining;
        child_options.limits.max_signature_scan_bytes = self.signature_remaining;
        child_options.limits.max_depth = self.options.limits.max_depth.saturating_sub(1);
        let child =
            analyze_artifacts_with_memory(bytes, None, child_options, self.omission_memory)?;
        self.merge_child(child, origin, entry_index)
    }

    fn append_unanalyzed(
        &mut self,
        bytes: Vec<u8>,
        origin: ArtifactOrigin,
    ) -> Result<(), Box<dyn Error>> {
        // Member identity needs a complete byte pass even when inspection is skipped
        self.report.work_bytes += bytes.len();
        let length = bytes.len();
        let mut origins = Vec::new();
        super::analysis_memory::grow_vec(&mut origins, self.omission_memory, 1)?;
        origins.push(origin);
        super::analysis_memory::charge(self.omission_memory, 128)?;
        let index = self.merge_artifact(AnalyzedArtifact {
            index: 0,
            origins,
            sha256: l2_workbench::sha256(&bytes),
            signature_match_count: 0,
            signatures_scanned: false,
            validation: ValidationSummary {
                state: ArtifactValidationState::Omitted,
                format: None,
                boundary: None,
                range: None,
                structure_count: 0,
            },
            bytes,
        })?;
        let omission = if self.options.limits.max_depth == 0 {
            AnalysisOmission::DepthLimit {
                artifact_index: index,
                maximum: 0,
            }
        } else if length > self.options.limits.max_input_bytes {
            AnalysisOmission::InputLimit {
                length,
                maximum: self.options.limits.max_input_bytes,
            }
        } else {
            AnalysisOmission::SignatureScanLimit {
                artifact_index: index,
                requested: length,
                remaining: 0,
            }
        };
        self.push_omission(omission)?;
        Ok(())
    }

    fn merge_child(
        &mut self,
        mut child: ArtifactAnalysis,
        origin: ArtifactOrigin,
        entry_index: usize,
    ) -> Result<(), Box<dyn Error>> {
        let signature_work = child
            .artifacts
            .iter()
            .filter(|artifact| artifact.signatures_scanned)
            .try_fold(0_usize, |sum, artifact| {
                sum.checked_add(artifact.bytes.len())
            })
            .ok_or("signature work overflows")?;
        self.signature_remaining = self
            .signature_remaining
            .checked_sub(signature_work)
            .ok_or("signature scan budget exceeded")?;
        self.report.work_bytes = self
            .report
            .work_bytes
            .checked_add(child.work_bytes)
            .ok_or("artifact work overflows")?;
        self.zip_remaining = self
            .zip_remaining
            .checked_sub(child.zip_expanded_work_bytes)
            .ok_or("ZIP expansion budget exceeded")?;
        self.report.zip_expanded_work_bytes = self
            .report
            .zip_expanded_work_bytes
            .checked_add(child.zip_expanded_work_bytes)
            .ok_or("ZIP expansion work overflows")?;
        let mut index_memory = self
            .omission_memory
            .split_off(0)
            .ok_or("index lease missing")?;
        let mut indices = Vec::new();
        super::analysis_memory::grow_vec(&mut indices, &mut index_memory, child.artifacts.len())?;
        let mut origin = Some(origin);
        for mut artifact in child.artifacts.drain(..) {
            for candidate in &mut artifact.origins {
                match candidate {
                    ArtifactOrigin::Source => {
                        *candidate = origin.take().ok_or("duplicate member source origin")?;
                    }
                    ArtifactOrigin::EmbeddedObject { parent_index, .. }
                    | ArtifactOrigin::ArchiveMember { parent_index, .. }
                    | ArtifactOrigin::Transformation { parent_index, .. } => {
                        *parent_index = *indices
                            .get(*parent_index)
                            .ok_or("member origin index missing")?;
                    }
                    ArtifactOrigin::SourceRange { .. }
                    | ArtifactOrigin::SourceArchiveMember { .. } => {}
                }
            }
            indices.push(self.merge_artifact(artifact)?);
        }
        for omission in child.omissions {
            let omission = rebase_omission(omission, &indices, entry_index, self.omission_memory)?;
            // The child analyzer already admitted any owned omission payload
            super::analysis_memory::reserve_omission(
                &mut self.report.omissions,
                self.omission_memory,
            )?;
            self.report.omissions.push(omission);
        }
        for mut region in child.region_transform_reports {
            region.artifact_index = *indices
                .get(region.artifact_index)
                .ok_or("region artifact index missing")?;
            super::analysis_memory::grow_vec(
                &mut self.report.region_transform_reports,
                self.omission_memory,
                1,
            )?;
            self.report.region_transform_reports.push(region);
        }
        Ok(())
    }

    fn merge_artifact(&mut self, mut artifact: AnalyzedArtifact) -> Result<usize, Box<dyn Error>> {
        if let Some(existing) =
            self.report.artifacts.iter_mut().find(|existing| {
                existing.sha256 == artifact.sha256 && existing.bytes == artifact.bytes
            })
        {
            for origin in artifact.origins {
                if !existing.origins.contains(&origin) {
                    if existing.origins.len() >= self.options.limits.max_artifacts {
                        super::analysis_memory::reserve_omission(
                            &mut self.report.omissions,
                            self.omission_memory,
                        )?;
                        self.report.omissions.push(AnalysisOmission::ArtifactLimit {
                            maximum: self.options.limits.max_artifacts,
                        });
                    } else {
                        super::analysis_memory::grow_vec(
                            &mut existing.origins,
                            self.omission_memory,
                            1,
                        )?;
                        existing.origins.push(origin);
                    }
                }
            }
            Ok(existing.index)
        } else {
            let index = self.next_index;
            self.next_index = self
                .next_index
                .checked_add(1)
                .ok_or("artifact index overflows")?;
            artifact.index = index;
            let added_bytes = artifact.bytes.len();
            super::analysis_memory::grow_vec(&mut self.report.artifacts, self.omission_memory, 1)?;
            self.report.artifacts.push(artifact);
            self.used_output = self
                .used_output
                .checked_add(added_bytes)
                .ok_or("artifact output size overflows")?;
            Ok(index)
        }
    }

    fn push_omission(&mut self, omission: AnalysisOmission) -> Result<(), Box<dyn Error>> {
        super::analysis_memory::reserve_omission(&mut self.report.omissions, self.omission_memory)?;
        super::analysis_memory::charge_omission_payload(&omission, self.omission_memory)?;
        self.report.omissions.push(omission);
        Ok(())
    }

    fn member_origin(
        &mut self,
        metadata: &ZipArtifactEntryMetadata,
    ) -> Result<ArtifactOrigin, Box<dyn Error>> {
        let preview_bytes = metadata.raw_name.len().min(32) * 2;
        let source_digest_bytes = match self.parent {
            ArchiveParent::Artifact(_) => 0,
            ArchiveParent::Source(digest) => digest.len(),
        };
        // Admit the name digest and preview before constructing member provenance
        super::analysis_memory::charge(
            self.omission_memory,
            128 + preview_bytes + source_digest_bytes,
        )?;
        Ok(match self.parent {
            ArchiveParent::Artifact(index) => {
                archive_member_origin(index, self.archive_length, metadata)
            }
            ArchiveParent::Source(digest) => {
                source_archive_member_origin(digest, self.archive_length, metadata)
            }
        })
    }

    const fn archive_range(&self) -> FileRange {
        FileRange {
            offset: 0,
            length: self.archive_length,
        }
    }

    const fn parser_omission(
        &self,
        entry_index: usize,
        reason: ZipArtifactOmissionReason,
    ) -> AnalysisOmission {
        match self.parent {
            ArchiveParent::Artifact(artifact_index) => AnalysisOmission::ZipMember {
                artifact_index,
                entry_index,
                reason,
            },
            ArchiveParent::Source(_) => AnalysisOmission::SourceArchiveMemberOmission {
                range: self.archive_range(),
                entry_index,
                reason,
            },
        }
    }

    const fn output_omission(
        &self,
        entry_index: usize,
        length: usize,
        remaining: usize,
    ) -> AnalysisOmission {
        match self.parent {
            ArchiveParent::Artifact(parent_index) => AnalysisOmission::OutputLimit {
                parent_index,
                length,
                remaining,
            },
            ArchiveParent::Source(_) => AnalysisOmission::SourceArchiveMemberOutputLimit {
                range: self.archive_range(),
                entry_index,
                length,
                remaining,
            },
        }
    }

    const fn work_omission(
        &self,
        entry_index: usize,
        requested: usize,
        remaining: usize,
    ) -> AnalysisOmission {
        match self.parent {
            ArchiveParent::Artifact(artifact_index) => AnalysisOmission::WorkLimit {
                artifact_index,
                stage: AnalysisStage::ArtifactIdentity,
                requested,
                remaining,
            },
            ArchiveParent::Source(_) => AnalysisOmission::SourceArchiveMemberWorkLimit {
                range: self.archive_range(),
                entry_index,
                stage: AnalysisStage::ArtifactIdentity,
                requested,
                remaining,
            },
        }
    }
}

fn rebase_omission(
    mut omission: AnalysisOmission,
    indices: &[usize],
    entry_index: usize,
    memory: &mut MemoryLease,
) -> Result<AnalysisOmission, Box<dyn Error>> {
    let index = match &mut omission {
        AnalysisOmission::OutputLimit { parent_index, .. } => Some(parent_index),
        AnalysisOmission::DepthLimit { artifact_index, .. }
        | AnalysisOmission::WorkLimit { artifact_index, .. }
        | AnalysisOmission::SignatureScanLimit { artifact_index, .. }
        | AnalysisOmission::ValidationLimit { artifact_index, .. }
        | AnalysisOmission::TransformInputLimit { artifact_index, .. }
        | AnalysisOmission::TransformFailed { artifact_index, .. }
        | AnalysisOmission::ZipMember { artifact_index, .. }
        | AnalysisOmission::EmbeddedDiscovery { artifact_index, .. } => Some(artifact_index),
        _ => None,
    };
    if let Some(index) = index {
        *index = *indices
            .get(*index)
            .ok_or_else(|| io::Error::other("member omission index missing"))?;
    } else if matches!(
        omission,
        AnalysisOmission::InputLimit { .. } | AnalysisOmission::SourceOutputLimit { .. }
    ) {
        omission = AnalysisOmission::SourceRangeValidationLimit {
            format: AnalysisFormat::Zip,
            reason: super::analysis_memory::format_message(
                format_args!("member {entry_index}: {omission:?}"),
                memory,
            )?,
        };
    }
    Ok(omission)
}

#[cfg(test)]
mod tests {
    use super::*;
    use l2_workbench::{
        artifact::{analyze_artifacts, zip::inspect_zip},
        job::{MemoryBudget, MemoryClass},
    };
    use std::io::{Cursor, Write};
    use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

    fn zip_with_entries(entries: &[(&str, &[u8])]) -> Result<Vec<u8>, Box<dyn Error>> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            for (name, bytes) in entries {
                writer.start_file(*name, options)?;
                writer.write_all(bytes)?;
            }
            writer.finish()?;
        }
        Ok(cursor.into_inner())
    }

    #[test]
    fn empty_zip_member_when_output_budget_is_full_records_omission_without_error()
    -> Result<(), Box<dyn Error>> {
        let archive = inspect_zip(&zip_with_entries(&[
            ("first.bin", b"abcd"),
            ("empty.bin", b""),
        ])?)?;
        let mut options = ArtifactAnalysisOptions::default();
        options.limits.max_total_output_bytes = 4;
        let mut report = analyze_artifacts(b"", ArtifactAnalysisOptions::default())?;
        report.artifacts.clear();
        report.omissions.clear();
        report.work_bytes = 0;
        let budget = MemoryBudget::new(1024 * 1024);
        let mut omissions = budget.try_reserve(MemoryClass::Executor, 0)?;
        append_members(&mut report, archive, 0, options, &mut omissions)?;
        assert_eq!(report.artifacts.len(), 1);
        assert!(report.omissions.iter().any(|omission| matches!(
            omission,
            AnalysisOmission::OutputLimit {
                parent_index: 0,
                length: 0,
                remaining: 0,
            }
        )));
        Ok(())
    }

    #[test]
    fn unanalyzed_duplicate_members_deduplicate_artifacts() -> Result<(), Box<dyn Error>> {
        let archive = inspect_zip(&zip_with_entries(&[
            ("a.bin", b"duplicate"),
            ("b.bin", b"duplicate"),
        ])?)?;
        let mut options = ArtifactAnalysisOptions::default();
        options.limits.max_depth = 0;
        let mut report = analyze_artifacts(b"", ArtifactAnalysisOptions::default())?;
        report.artifacts.clear();
        report.omissions.clear();
        report.work_bytes = 0;
        let budget = MemoryBudget::new(1024 * 1024);
        let mut omissions = budget.try_reserve(MemoryClass::Executor, 0)?;
        append_members(&mut report, archive, 0, options, &mut omissions)?;
        assert_eq!(report.artifacts.len(), 1);
        assert_eq!(
            report
                .artifacts
                .first()
                .map(|artifact| artifact.origins.len()),
            Some(2)
        );
        Ok(())
    }
}
