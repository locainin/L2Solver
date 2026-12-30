//! Independent outcomes for retained ZIP entries and optional region searches

use super::super::file_artifact::FileArtifact;
use l2_workbench::artifact::{
    AnalysisFormat, ArtifactAnalysis, ArtifactOrigin, ArtifactValidationState,
};
use serde::Serialize;
use std::error::Error;

#[derive(Clone, Copy, Default, Serialize)]
pub(in crate::refine) struct ZipCoverage {
    pub(in crate::refine) validated_archives: usize,
    pub(in crate::refine) declared_entries: usize,
    pub(in crate::refine) verified_entries_retained: usize,
}

impl ZipCoverage {
    pub(super) fn for_source(
        report: &ArtifactAnalysis,
        files: &[FileArtifact],
        source_index: usize,
    ) -> Result<Option<Self>, Box<dyn Error>> {
        // File-backed artifacts are appended in source order during analysis
        let files = files
            .iter()
            .rev()
            .take_while(|file| file.source_index == source_index);
        let mut coverage = Self::default();
        for validation in report
            .artifacts
            .iter()
            .map(|a| a.validation)
            .chain(files.map(|a| a.validation))
        {
            if validation.state == ArtifactValidationState::Validated
                && validation.format == Some(AnalysisFormat::Zip)
            {
                coverage.validated_archives += 1;
                coverage.declared_entries = coverage
                    .declared_entries
                    .checked_add(validation.structure_count)
                    .ok_or("archive entry count overflows")?;
            }
        }
        if coverage.validated_archives == 0 {
            return Ok(None);
        }
        // The parser checks CRC and expanded size before emitting an ArchiveMember
        // origin. SourceArchiveMember references an unretained parent and has no
        // corresponding declared count in the published archive population
        coverage.verified_entries_retained = report
            .artifacts
            .iter()
            .flat_map(|a| &a.origins)
            .filter(|o| matches!(o, ArtifactOrigin::ArchiveMember { .. }))
            .count();
        if coverage.verified_entries_retained > coverage.declared_entries {
            return Err("retained ZIP entries exceed archive declarations".into());
        }
        Ok(Some(coverage))
    }
}

#[derive(Clone, Copy, Default, Serialize)]
pub(in crate::refine) struct RegionOmissions {
    incomplete_reports: usize,
    ranges_or_cues: usize,
    bytes: usize,
    proposals: usize,
    assessments: usize,
}

impl RegionOmissions {
    pub(super) fn for_source(report: &ArtifactAnalysis) -> Result<Option<Self>, Box<dyn Error>> {
        let mut totals = Self::default();
        for artifact in &report.region_transform_reports {
            let coverage = artifact.report.coverage;
            if !coverage.complete {
                totals.incomplete_reports += 1;
                let omitted = coverage.omissions;
                totals.ranges_or_cues = [
                    omitted.regions,
                    omitted.cues,
                    omitted.invalid_cues,
                    omitted.incomplete_regions,
                ]
                .into_iter()
                .try_fold(totals.ranges_or_cues, usize::checked_add)
                .ok_or("region omission count overflows")?;
                totals.bytes = totals
                    .bytes
                    .checked_add(omitted.scan_bytes)
                    .and_then(|n| n.checked_add(omitted.region_bytes))
                    .ok_or("omitted region byte count overflows")?;
            }
            for region in &artifact.report.regions {
                let omissions = &region.proposal_report.omissions;
                totals.proposals = totals
                    .proposals
                    .checked_add(omissions.candidates)
                    .ok_or("omitted proposal count overflows")?;
                totals.assessments = totals
                    .assessments
                    .checked_add(omissions.reports)
                    .ok_or("omitted assessment count overflows")?;
            }
        }
        Ok(
            (totals.incomplete_reports != 0 || totals.proposals != 0 || totals.assessments != 0)
                .then_some(totals),
        )
    }

    pub(super) fn reason(self) -> String {
        if self.incomplete_reports > 0 {
            format!(
                "bounded region search was incomplete ({} range or cue(s) and {} byte(s) omitted)",
                self.ranges_or_cues, self.bytes
            )
        } else {
            format!(
                "bounded region syntax checks omitted {} candidate(s) and {} assessment(s)",
                self.proposals, self.assessments
            )
        }
    }
}
