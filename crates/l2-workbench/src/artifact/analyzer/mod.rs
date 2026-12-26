//! Analyze one byte object through the existing bounded artifact and derivation engines

use crate::recovery::regions::RegionCueOrigin;

mod helpers;
mod memory;
mod model;
mod omission;
mod queue;
mod stages;
mod transforms;

pub(super) use helpers::validate_limits;
pub use helpers::{archive_member_origin, source_archive_member_origin};
pub use model::{
    AnalysisBoundary, AnalysisFormat, AnalysisStage, AnalysisStatus, AnalyzedArtifact,
    AnalyzerError, AnalyzerLimits, ArtifactAnalysis, ArtifactAnalysisOptions, ArtifactOrigin,
    ArtifactRegionTransformReport, ArtifactValidationState, RecoveryMode, ValidationSummary,
};
pub use omission::AnalysisOmission;
pub use queue::{
    analyze_artifacts, analyze_artifacts_with_memory, analyze_artifacts_with_source_sha256,
};
