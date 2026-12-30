//! Identify capture results independently of output paths and presentation settings

use crate::{
    arguments::ExportOptions,
    result_directory::{ResultIdentity, ResultKind},
};
use l2_workbench::job::{Job, cache::SourceIdentity};
use serde_json::json;
use std::error::Error;

// Bind every file-backed package to its complete input. A sample is still
// useful for finding an index, but cannot authorize an evidence publication
fn capture_identity(options: &ExportOptions, job: &Job) -> Result<SourceIdentity, Box<dyn Error>> {
    SourceIdentity::sha256_file_with_check_and_observer(
        &options.capture,
        || job.check_cancelled().map_err(std::io::Error::other),
        |_| Ok(()),
    )
    .map_err(|error| -> Box<dyn Error> {
        // Preserve the cancellation cause across the cache and filesystem wrappers
        if crate::recovery_job::is_cancellation(&error) {
            return Box::new(error);
        }
        std::io::Error::other(format!(
            "cannot open capture {} as a stable regular, non-symlink file: {error}",
            options.capture.display()
        ))
        .into()
    })
}

pub(super) fn identity(
    options: &ExportOptions,
    job: &Job,
) -> Result<ResultIdentity, Box<dyn Error>> {
    Ok(ResultIdentity {
        kind: ResultKind::Extract,
        algorithm_version: super::recovery_cache::RECOVERY_STAGE_VERSION,
        source: capture_identity(options, job)?,
        settings: json!({
            "file_carving_version": 2,
            "evidence_retention": "all_cases",
            "native_case_version": crate::workbench::full_source::NATIVE_CASE_VERSION,
            "evidence_encoding_version": super::evidence::ENCODING_VERSION,
            "evidence_compression_policy": super::evidence::COMPRESSION_POLICY_VERSION,
            "transform_proposal_version": l2_workbench::recovery::proposals::TRANSFORM_PROPOSAL_FORMAT_VERSION,
            "profile": options.recovery.profile,
            "memory_limit": options.recovery.memory_limit,
            "require_tshark": options.require_tshark,
            "tshark": crate::workbench::tshark_cache_identity(Some(job)),
        }),
    })
}

pub(super) fn check_source_unchanged(
    options: &ExportOptions,
    identity: &ResultIdentity,
    job: &Job,
) -> Result<(), Box<dyn Error>> {
    if identity.source != capture_identity(options, job)? {
        return Err("capture changed during extraction, the previous output remains intact".into());
    }
    Ok(())
}
