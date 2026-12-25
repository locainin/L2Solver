use super::cache::validate_cached_source_artifact;
use crate::refine::input::{LoadedSource, SourceData};
use l2_workbench::artifact::{
    AnalysisStatus, AnalyzedArtifact, ArtifactAnalysis, ArtifactOrigin, ArtifactValidationState,
    ValidationSummary,
};

#[test]
fn validate_cached_source_artifact_checks_non_first_entries() {
    let source = LoadedSource {
        label: String::from("input.bin"),
        data: SourceData::Memory {
            bytes: b"expected".to_vec(),
            sha256: l2_workbench::sha256(b"expected"),
            _memory: None,
        },
    };
    let empty_validation = ValidationSummary {
        state: ArtifactValidationState::Unsupported,
        format: None,
        boundary: None,
        range: None,
        structure_count: 0,
    };
    let report = ArtifactAnalysis {
        source_sha256: l2_workbench::sha256(b"expected"),
        source_length: 8,
        artifacts: vec![
            AnalyzedArtifact {
                index: 0,
                origins: Vec::new(),
                sha256: l2_workbench::sha256(b"other"),
                signature_match_count: 0,
                signatures_scanned: false,
                validation: empty_validation,
                bytes: b"other".to_vec(),
            },
            AnalyzedArtifact {
                index: 1,
                origins: vec![ArtifactOrigin::Source],
                sha256: l2_workbench::sha256(b"tampered"),
                signature_match_count: 0,
                signatures_scanned: false,
                validation: empty_validation,
                bytes: b"tampered".to_vec(),
            },
        ],
        status: AnalysisStatus::Complete,
        omissions: Vec::new(),
        region_transform_reports: Vec::new(),
        work_bytes: 0,
        zip_expanded_work_bytes: 0,
    };
    assert!(validate_cached_source_artifact(&report, &source).is_err());
}
