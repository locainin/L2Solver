mod io;
mod validation;
mod verify;

pub use verify::verify_extract;

pub(super) use io::{ManifestFileIdentity, append_receipt, verify_named_manifest};
#[cfg(test)]
pub(super) use io::{deserialize_manifest_value, ensure_same_manifest_identity};
pub(super) use validation::source_matches_manifest_digest;

use super::stamp::OutputFileStamp;
use super::{ResultIdentity, ResultKind, bounded};
use crate::publish;
use io::{deserialize_limited_manifest, read_manifest_path};
use l2_workbench::job::{Job, JobError, JobSnapshot};
use serde::{Deserialize, Serialize};
use std::{error::Error, fmt, fs, io as std_io, path::Path};
use validation::{
    SourceFacts, evidence_file, manifest_identity_facts, validate_artifacts,
    validate_directory_entries, validate_receipt, validate_staged_entries,
};

const MANIFEST_FILE: &str = "manifest.json";
const SUMMARY_FILE: &str = "summary.txt";
const EVIDENCE_FILE: &str = "evidence.jsonl";
const GZIP_EVIDENCE_FILE: &str = "evidence.jsonl.gz";
const LIMITATIONS_FILE: &str = "limitations.txt";
const MAX_DIRECTORY_ENTRIES: usize = 100_000;
const MAX_MANIFEST_BYTES: u64 = 512 * 1024 * 1024;
const MANIFEST_BUFFER_BYTES: usize = 16 * 1024;
const CONFLICT_HINT: &str = "; use --refresh to replace it or -o PATH to choose another directory";
/// Matches the default extraction artifact-count ceiling
pub(super) const MAX_RESULT_ARTIFACTS: usize = 16_384;
/// Matches the maximum refinement source-record count
pub(super) const MAX_RESULT_SOURCES: usize = 4_096;
/// Allows one stamp for each artifact and each declared metadata output
pub(super) const MAX_RESULT_OUTPUT_STAMPS: usize = MAX_RESULT_ARTIFACTS + 3;

/// State retained after the destination has been inspected
pub(super) enum DirectoryState {
    /// The destination name was absent
    Missing,
    /// An older extraction is safe but has no reusable receipt
    Legacy {
        /// Held directory for identity and replacement checks
        prepared: publish::PreparedDirectoryReplacement,
        /// Identity of the manifest that was parsed during inspection
        manifest_identity: ManifestFileIdentity,
    },
    /// A result published with the current receipt format
    Owned {
        /// Held directory for identity and replacement checks
        prepared: publish::PreparedDirectoryReplacement,
        /// Parsed manifest data used for the whitelist
        manifest: OwnedManifest,
        /// Job and output receipts stored in the manifest
        receipt: Box<ResultReceipt>,
        /// Identity of the manifest that was parsed during inspection
        manifest_identity: ManifestFileIdentity,
    },
}

/// Manifest facts needed to validate ownership and the directory's exact file set
pub(super) struct OwnedManifest {
    /// Overall completion recorded by the generating workflow
    pub complete: bool,
    /// A transient denial leaves stages eligible for retry under the same plan
    pub memory_limited: bool,
    /// Safe flat output artifacts declared by the manifest
    pub artifacts: Vec<ManifestArtifact>,
    /// Sidecar selected by the extract manifest, or absent for refinement results
    pub evidence_file: Option<String>,
    /// Strong source SHA-256 values recorded by the generating workflow
    pub source_sha256s: Vec<Option<String>>,
    /// Strong identity for the complete ordered source set
    pub source_identity_sha256: Option<String>,
    /// Ordered refinement labels bind reused output provenance to the input names
    pub source_labels: Vec<Option<String>>,
}

/// One declared artifact from an extract or refine manifest
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub(super) struct ManifestArtifact {
    /// Safe flat artifact name
    #[serde(deserialize_with = "bounded::deserialize_file_name")]
    pub file: String,
    /// Byte length recorded by the generating workflow
    pub byte_length: u64,
    /// Strong digest when the workflow's manifest already contains one
    #[serde(default)]
    #[serde(deserialize_with = "bounded::deserialize_optional_sha256")]
    pub sha256: Option<String>,
}

/// Receipt embedded in the existing manifest's `l2solver_result` field
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct ResultReceipt {
    /// Receipt format version
    pub schema_version: u32,
    /// Stable algorithm and source identity
    pub identity: ResultIdentity,
    /// Whether the published result completed every requested component
    pub complete: bool,
    /// Strong source identities copied from the generating manifest
    #[serde(deserialize_with = "bounded::deserialize_source_digests")]
    pub source_sha256s: Vec<Option<String>>,
    /// Strong identity for the complete ordered source set
    #[serde(deserialize_with = "bounded::deserialize_optional_sha256")]
    pub source_identity_sha256: Option<String>,
    /// Job state at the start of atomic publication
    #[serde(deserialize_with = "bounded::deserialize_job_snapshot")]
    pub job: JobSnapshot,
    /// File stamps for every output except the manifest containing this receipt
    #[serde(deserialize_with = "deserialize_output_stamps")]
    pub output_files: Vec<OutputFileStamp>,
}

fn deserialize_output_stamps<'de, D>(deserializer: D) -> Result<Vec<OutputFileStamp>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bounded::deserialize_limited_seq::<D, OutputFileStamp, MAX_RESULT_OUTPUT_STAMPS>(deserializer)
}

fn deserialize_artifacts<'de, D>(deserializer: D) -> Result<Vec<ManifestArtifact>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bounded::deserialize_limited_seq::<D, ManifestArtifact, MAX_RESULT_ARTIFACTS>(deserializer)
}

fn deserialize_optional_sources<'de, D>(deserializer: D) -> Result<Option<Vec<RawSource>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bounded::deserialize_optional_seq::<D, RawSource, MAX_RESULT_SOURCES>(deserializer)
}

fn deserialize_status<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bounded::deserialize_optional_limited_string::<D, 8>(deserializer)
}

fn deserialize_optional_source_label<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bounded::deserialize_optional_limited_string::<D, 1024>(deserializer)
}

// Reuse needs one scalar from the discovery ledger. Leave the detailed
// reconciliation to the independent verifier
#[derive(Default, Deserialize)]
struct DiscoveryStatus {
    #[serde(default)]
    recovery: RecoveryStatus,
}

#[derive(Default, Deserialize)]
struct RecoveryStatus {
    #[serde(default)]
    memory_limited_cases: u64,
}

#[derive(Deserialize)]
struct RawManifest {
    #[serde(default)]
    discovery_coverage: DiscoveryStatus,
    schema_version: u32,
    #[serde(default)]
    #[serde(deserialize_with = "deserialize_status")]
    export_status: Option<String>,
    #[serde(default)]
    complete: Option<bool>,
    #[serde(default)]
    evidence: Option<RawEvidence>,
    #[serde(default)]
    full_source_coverage: Option<RawFullSourceCoverage>,
    #[serde(default)]
    #[serde(deserialize_with = "deserialize_optional_sources")]
    sources: Option<Vec<RawSource>>,
    #[serde(default)]
    #[serde(deserialize_with = "deserialize_artifacts")]
    artifacts: Vec<ManifestArtifact>,
    #[serde(default)]
    l2solver_result: Option<ResultReceipt>,
}

#[derive(Deserialize)]
struct RawEvidence {
    #[serde(deserialize_with = "bounded::deserialize_file_name")]
    file: String,
}

#[derive(Deserialize)]
struct RawFullSourceCoverage {
    source: RawSourceIdentity,
}

#[derive(Deserialize)]
struct RawSourceIdentity {
    #[serde(deserialize_with = "bounded::deserialize_source_id")]
    source_id: String,
}

#[derive(Deserialize)]
struct RawSource {
    #[serde(default, deserialize_with = "deserialize_optional_source_label")]
    label: Option<String>,
    byte_length: u64,
    #[serde(default, deserialize_with = "bounded::deserialize_optional_sha256")]
    sha256: Option<String>,
}

pub(super) fn inspect(
    path: &Path,
    kind: ResultKind,
    job: &Job,
) -> Result<super::ResultDirectory, Box<dyn Error>> {
    job.check_cancelled()?;
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_dir() => inspect_existing(path, kind, job),
        Ok(_) => {
            Err(actionable_conflict("result destination exists and is not a real directory").into())
        }
        Err(error) if error.kind() == std_io::ErrorKind::NotFound => {
            publish::check_new_directory_destination(path)?;
            Ok(super::ResultDirectory {
                path: path.to_owned(),
                kind,
                state: DirectoryState::Missing,
            })
        }
        Err(error) => Err(error.into()),
    }
}

fn inspect_existing(
    path: &Path,
    kind: ResultKind,
    job: &Job,
) -> Result<super::ResultDirectory, Box<dyn Error>> {
    let prepared = publish::prepare_directory_replacement(path).map_err(|error| {
        std_io::Error::new(
            std_io::ErrorKind::InvalidInput,
            format!("existing result destination is unsafe: {error}; use -o PATH to choose another directory"),
        )
    })?;
    let manifest_file = prepared.open_file(MANIFEST_FILE).map_err(|error| {
        if error.kind() == std_io::ErrorKind::NotFound {
            return unrelated_output_directory();
        }
        actionable_conflict(&format!(
            "could not safely open the existing result manifest: {error}"
        ))
    })?;
    let metadata = manifest_file.metadata()?;
    // The manifest is ownership evidence for both refresh and reuse
    super::stamp::verify_reuse_file_permissions(
        &prepared,
        &manifest_file,
        &metadata,
        MANIFEST_FILE,
    )?;
    let (raw, manifest_identity) =
        deserialize_limited_manifest(manifest_file, &metadata, MAX_MANIFEST_BYTES, job).map_err(
            |error| {
                if error.is::<JobError>() || crate::memory_error::find(error.as_ref()).is_some() {
                    error
                } else {
                    Box::new(ManifestInspectionError(error)) as Box<dyn Error>
                }
            },
        )?;
    verify_named_manifest(&prepared, manifest_identity)?;
    inspect_prepared(path, kind, prepared, raw, manifest_identity).map_err(|error| {
        // Preserve PermissionDenied and JobError/MemoryError directly without flattening source()
        if error
            .downcast_ref::<std_io::Error>()
            .is_some_and(|io_err| io_err.kind() == std_io::ErrorKind::PermissionDenied)
            || error.is::<JobError>()
            || crate::memory_error::find(error.as_ref()).is_some()
        {
            error
        } else {
            Box::new(ReuseInspectionError(error)) as Box<dyn Error>
        }
    })
}

#[derive(Debug)]
struct ReuseInspectionError(Box<dyn Error>);

impl fmt::Display for ReuseInspectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = self.0.to_string();
        if message.contains(CONFLICT_HINT) {
            write!(
                formatter,
                "existing result directory cannot be reused: {message}"
            )
        } else {
            write!(
                formatter,
                "existing result directory cannot be reused: {message}{CONFLICT_HINT}"
            )
        }
    }
}

impl Error for ReuseInspectionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.0.as_ref())
    }
}

#[derive(Debug)]
struct ManifestInspectionError(Box<dyn Error>);

impl fmt::Display for ManifestInspectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "existing result manifest is invalid: {}{CONFLICT_HINT}",
            self.0
        )
    }
}

impl Error for ManifestInspectionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.0.as_ref())
    }
}

fn build_owned_manifest(
    raw: RawManifest,
    kind: ResultKind,
) -> Result<(OwnedManifest, Option<ResultReceipt>), Box<dyn Error>> {
    let SourceFacts {
        complete,
        source_sha256s,
        source_identity_sha256,
    } = manifest_identity_facts(&raw, kind)?;
    let evidence_file = evidence_file(&raw, kind)?;
    let source_labels = raw.sources.as_ref().map_or_else(Vec::new, |sources| {
        sources.iter().map(|source| source.label.clone()).collect()
    });
    let manifest = OwnedManifest {
        complete,
        memory_limited: raw.discovery_coverage.recovery.memory_limited_cases != 0,
        evidence_file,
        source_labels,
        artifacts: validate_artifacts(raw.artifacts)?,
        source_sha256s,
        source_identity_sha256,
    };
    // Publication, reuse and verification must accept the same receipt
    if let Some(receipt) = &raw.l2solver_result {
        validate_receipt(receipt, &manifest, kind)?;
    }
    Ok((manifest, raw.l2solver_result))
}

fn inspect_prepared(
    path: &Path,
    kind: ResultKind,
    prepared: publish::PreparedDirectoryReplacement,
    raw: RawManifest,
    manifest_identity: ManifestFileIdentity,
) -> Result<super::ResultDirectory, Box<dyn Error>> {
    let (manifest, receipt) = build_owned_manifest(raw, kind)?;
    let state = if let Some(receipt) = receipt {
        validate_directory_entries(&prepared, &manifest, Some(&receipt))?;
        DirectoryState::Owned {
            prepared,
            manifest,
            receipt: Box::new(receipt),
            manifest_identity,
        }
    } else if kind == ResultKind::Extract {
        validate_directory_entries(&prepared, &manifest, None)?;
        DirectoryState::Legacy {
            prepared,
            manifest_identity,
        }
    } else {
        return Err(actionable_conflict(
            "existing directory is not a result owned by this workflow",
        )
        .into());
    };

    Ok(super::ResultDirectory {
        path: path.to_owned(),
        kind,
        state,
    })
}

pub(super) fn parse_staged_manifest(
    path: &Path,
    kind: ResultKind,
    job: &Job,
) -> Result<OwnedManifest, Box<dyn Error>> {
    let raw = read_manifest_path::<RawManifest>(path, job)?;
    if raw.l2solver_result.is_some() {
        return Err(invalid_result("writer supplied a reserved l2solver_result field").into());
    }
    let (manifest, _) = build_owned_manifest(raw, kind)?;
    Ok(manifest)
}

pub(super) fn validate_staged_receipt(
    path: &Path,
    kind: ResultKind,
    job: &Job,
) -> Result<(), Box<dyn Error>> {
    let raw = read_manifest_path::<RawManifest>(path, job)?;
    let (manifest, receipt) = build_owned_manifest(raw, kind)?;
    let receipt = receipt
        .as_ref()
        .ok_or_else(|| invalid_result("generated result receipt is missing"))?;
    validate_staged_entries(path, &manifest, Some(receipt))?;
    Ok(())
}

pub(super) fn staged_output_files(
    path: &Path,
    manifest: &OwnedManifest,
) -> Result<Vec<String>, Box<dyn Error>> {
    validate_staged_entries(path, manifest, None)
}

pub(super) fn actionable_conflict(message: &str) -> std_io::Error {
    std_io::Error::new(
        std_io::ErrorKind::InvalidInput,
        format!("{message}{CONFLICT_HINT}"),
    )
}

fn unrelated_output_directory() -> std_io::Error {
    std_io::Error::new(
        std_io::ErrorKind::InvalidInput,
        "existing output directory is not owned by l2solver; choose an unused -o PATH",
    )
}

fn invalid_result(message: &str) -> std_io::Error {
    std_io::Error::new(std_io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
#[path = "../../tests/result_directory/manifest_validation.rs"]
mod tests;
