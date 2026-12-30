//! Coordinate full-source artifact recovery and atomic collection publication

mod artifact_collection;
mod collection;
mod coverage;
mod evidence;
mod limitations;
mod manifest;
mod media;
mod pdf;
mod processing;
mod provenance;
mod recovery_cache;
mod run;
mod session;
mod summary;
mod tshark_objects;
mod workspace;

#[cfg(test)]
#[path = "../../tests/export/collection.rs"]
mod collection_tests;
#[cfg(test)]
#[path = "../../tests/export/coverage.rs"]
mod coverage_tests;
#[cfg(test)]
#[path = "../../tests/export/evidence.rs"]
mod evidence_tests;
#[cfg(test)]
#[path = "../../tests/export/limitations.rs"]
mod limitation_tests;
#[cfg(test)]
#[path = "../../tests/export/provenance.rs"]
mod provenance_tests;
#[cfg(test)]
#[path = "../../tests/export/source_identity.rs"]
mod source_identity_tests;

pub use coverage::RecoveryCoverage;
pub use media::contains_bounded_media;
pub use recovery_cache::BlockedFrame;
pub use run::run_with_job;
pub use workspace::Workspace;
pub use workspace::files as workspace_files;

#[cfg(test)]
use self::{
    artifact_collection::{
        ArtifactCollection, ArtifactCoverage, ArtifactLimits, ArtifactProvenance,
    },
    collection::{
        CaseArtifactIndex, capture_identity_matches, collect_case_artifacts_with_context,
        collect_cohort_artifacts, collect_matching_tshark_snapshot,
    },
    coverage::{
        DiscoveryCoverage, ExportCompletion, ExportCompletionInputs, RecoveryCaseKind,
        discovery_coverage, export_completion, flow_analysis_complete, tshark_is_complete,
    },
    evidence::{EvidenceCoverage, EvidenceSidecar},
    limitations::{CaseLimitationOrigin, LimitationSpool, write_artifact_limitations},
    manifest::write_manifest,
    provenance::{
        ArtifactSourceContext, CohortArtifactContextIndex, artifact_provenance,
        selected_artifact_source_ranges,
    },
    run::COHORT_ARTIFACT_LOOKUP_BUILDS,
    summary::{
        Summary, artifact_packet_summary, summary_text, write_reconstruction_omissions,
        write_recovery_status, write_tshark_contents,
    },
};
