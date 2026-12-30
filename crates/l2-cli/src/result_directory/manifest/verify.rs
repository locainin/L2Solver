//! Read-only extraction verification independent of the generating job and its cache

mod coverage;
mod frames;
mod sidecar;

use super::{
    MANIFEST_FILE, MAX_MANIFEST_BYTES, OwnedManifest, RawManifest, ResultKind, ResultReceipt,
    build_owned_manifest, deserialize_limited_manifest, invalid_result,
    io::deserialize_manifest_value, validate_directory_entries, verify_named_manifest,
};
use crate::{
    arguments::VerifyExtractOptions,
    publish::{PreparedDirectoryReplacement, prepare_directory_replacement},
    result_directory::stamp::{self, OutputHasher},
};
use coverage::PackageMetadata;
use l2_workbench::job::{Job, cache::SourceIdentity};
use serde::Serialize;
use std::{
    error::Error,
    fs::File,
    io::{Seek, Write},
    path::Path,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Serialize)]
struct Report<'a> {
    manifest_sha256: String,
    source_sha256: &'a str,
    source_verified: bool,
    output_hashes_complete: bool,
    export_status: &'static str,
    artifacts: usize,
    evidence_version: u32,
    #[serde(flatten)]
    checks: CoverageChecks,
    retained_cases: u64,
    omitted_cases: u64,
}

#[derive(Serialize)]
struct CoverageChecks {
    exact_frame_coverage: bool,
    recovery_ledger_verified: bool,
    task_dispositions_verified: bool,
}

impl Report<'_> {
    fn write(&self, output: &mut impl Write, json: bool) -> Result<()> {
        if json {
            serde_json::to_writer(&mut *output, self)?;
            writeln!(output)?;
            return Ok(());
        }
        if self.output_hashes_complete {
            writeln!(
                output,
                "Verified extraction package ({} export)",
                self.export_status
            )?;
        } else {
            writeln!(
                output,
                "Incomplete verification ({} export). Some output hashes are unavailable",
                self.export_status
            )?;
        }
        if !self.checks.recovery_ledger_verified {
            writeln!(
                output,
                "Full recovery ledger unavailable for earlier formats or omitted Cases"
            )?;
        }
        if !self.checks.exact_frame_coverage {
            writeln!(
                output,
                "Frame coverage could only be checked in part. The package predates exact intervals or omits Cases"
            )?;
        }
        writeln!(output, "Manifest SHA-256  {}", self.manifest_sha256)?;
        let source = if self.source_verified {
            "verified"
        } else {
            "recorded only"
        };
        writeln!(
            output,
            "Source SHA-256    {} ({source})",
            self.source_sha256
        )?;
        writeln!(
            output,
            "{} artifacts, evidence version {}, {} retained Cases, {} omitted Cases",
            self.artifacts, self.evidence_version, self.retained_cases, self.omitted_cases
        )?;
        Ok(())
    }
}

/// Verify extraction files and evidence without trusting cached metadata or the original paths
///
/// # Errors
/// Returns an error for unsafe, inconsistent, unreadable or unsupported packages
pub fn verify_extract(options: &VerifyExtractOptions, output: &mut impl Write) -> Result<bool> {
    let job = Job::new("verify-extract");
    // Hold the directory throughout verification, even when the package has been copied
    let directory = prepare_directory_replacement(&options.directory)?;
    let mut file = directory.open_file(MANIFEST_FILE)?;
    let metadata = file.metadata()?;
    stamp::verify_reuse_file_permissions(&directory, &file, &metadata, MANIFEST_FILE)?;
    let (raw, identity) = deserialize_limited_manifest::<RawManifest>(
        file.try_clone()?,
        &metadata,
        MAX_MANIFEST_BYTES,
        &job,
    )?;
    let kind = ResultKind::Extract;
    let (manifest, receipt) = build_owned_manifest(raw, kind)?;
    validate_directory_entries(&directory, &manifest, receipt.as_ref())?;

    let manifest_sha256 = digest(&mut file, metadata.len())?;
    if options
        .manifest_sha256
        .as_ref()
        .is_some_and(|expected| expected != &manifest_sha256)
    {
        return Err(invalid_result("manifest SHA-256 does not match the supplied digest").into());
    }
    // A second streaming projection keeps verification checks out of publication and reuse
    file.rewind()?;
    let mut coverage: PackageMetadata =
        deserialize_manifest_value(&mut file, metadata.len(), &job)?;
    verify_named_manifest(&directory, identity)?;
    let facts = coverage.check(&manifest, receipt.as_ref())?;
    let source = manifest
        .source_identity_sha256
        .as_deref()
        .ok_or("missing source SHA-256")?;
    if let Some(path) = &options.source {
        verify_source(path, coverage.source_bytes(), source)?;
    }
    let hashes = verify_outputs(&directory, &manifest, receipt.as_ref(), &job)?;
    let evidence = coverage.evidence.coverage;
    // Older sidecars carry aggregate counts only. Never imply they were
    // reconciled against a per-candidate sequence
    let stage = receipt.as_ref().map_or(0, |r| r.identity.algorithm_version);
    let has_dispositions = evidence.version() >= 8 && stage >= 47;
    let (exact_frame_coverage, retained) =
        sidecar::verify(&directory, &coverage, facts, source, stage)
            .map_err(|error| invalid_result(&format!("evidence verification failed: {error}")))?;
    coverage.reconcile(
        &mut file,
        metadata.len(),
        &job,
        manifest.complete,
        &retained,
    )?;
    verify_named_manifest(&directory, identity)?;
    let report = Report {
        manifest_sha256,
        source_sha256: source,
        source_verified: options.source.is_some(),
        output_hashes_complete: hashes,
        export_status: if manifest.complete {
            "complete"
        } else {
            "partial"
        },
        artifacts: manifest.artifacts.len(),
        evidence_version: evidence.version(),
        checks: CoverageChecks {
            exact_frame_coverage,
            recovery_ledger_verified: evidence.version() >= 8 && evidence.omitted_cases == 0,
            task_dispositions_verified: has_dispositions && evidence.omitted_cases == 0,
        },
        retained_cases: evidence.retained_cases,
        omitted_cases: evidence.omitted_cases,
    };
    report.write(output, options.json)?;
    Ok(manifest.complete && hashes)
}

fn digest(file: &mut File, length: u64) -> Result<String> {
    let SourceIdentity::Sha256(sha256) =
        SourceIdentity::sha256_open_file_with_expected_length_and_check(
            file,
            length,
            || Ok(()),
            |_| Ok(()),
        )?
    else {
        return Err(invalid_result("SHA-256 unavailable").into());
    };
    Ok(sha256)
}

fn verify_source(path: &Path, length: u64, expected: &str) -> Result<()> {
    // The manifest's capture label is informational and must never select a file to open
    let mut source = stamp::open_regular_path(path)?;
    if source.metadata()?.len() != length || digest(&mut source, length)? != expected {
        return Err(invalid_result("source bytes differ from the extraction manifest").into());
    }
    Ok(())
}

fn verify_outputs(
    directory: &PreparedDirectoryReplacement,
    manifest: &OwnedManifest,
    receipt: Option<&ResultReceipt>,
    job: &Job,
) -> Result<bool> {
    if let Some(receipt) = receipt {
        let mut hasher = OutputHasher::new(job);
        let mut complete = true;
        for output in &receipt.output_files {
            if output.sha256.is_some() {
                // Strict content checks deliberately ignore the publishing host's inode and times
                output.verify(directory, true, &mut hasher)?;
            } else {
                // Earlier receipts stamped some metadata files by length alone
                complete = false;
            }
        }
        return Ok(complete);
    }

    // Standard input exports have artifact digests but no reusable result receipt
    for artifact in &manifest.artifacts {
        let expected = artifact.sha256.as_ref().ok_or("missing artifact SHA-256")?;
        let mut file = directory.open_file(&artifact.file)?;
        let before = file.metadata()?;
        stamp::verify_reuse_file_permissions(directory, &file, &before, &artifact.file)?;
        if &digest(&mut file, artifact.byte_length)? != expected {
            return Err(invalid_result("artifact SHA-256 differs from the manifest").into());
        }
        stamp::verify_named_file(directory, &artifact.file, &before)?;
    }
    Ok(false)
}
