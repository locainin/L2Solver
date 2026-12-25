//! Validate manifest facts, artifact declarations, receipts, and directory entries

use super::super::{ResultKind, bounded, stamp};
use super::{
    EVIDENCE_FILE, GZIP_EVIDENCE_FILE, LIMITATIONS_FILE, MANIFEST_FILE, MAX_DIRECTORY_ENTRIES,
    ManifestArtifact, OwnedManifest, RawManifest, ResultReceipt, SUMMARY_FILE, actionable_conflict,
    invalid_result,
};
use crate::{publish, safe_filename::is_safe_flat_file_name};
use l2_workbench::job::cache::SourceIdentity;
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fs,
    path::Path,
};

pub(super) struct SourceFacts {
    pub(super) complete: bool,
    pub(super) source_sha256s: Vec<Option<String>>,
    pub(super) source_identity_sha256: Option<String>,
}

pub(super) fn manifest_identity_facts(
    raw: &RawManifest,
    kind: ResultKind,
) -> Result<SourceFacts, Box<dyn Error>> {
    if !matches!(
        (kind, raw.schema_version),
        (ResultKind::Extract, 1) | (ResultKind::Refine, 1 | 2)
    ) {
        return Err(invalid_result("result manifest schema is unsupported").into());
    }
    match kind {
        ResultKind::Extract => {
            let complete = match raw.export_status.as_deref() {
                Some("complete") => true,
                Some("partial") => false,
                _ => {
                    return Err(
                        invalid_result("extract manifest has no valid export status").into(),
                    );
                }
            };
            let source_id = raw
                .full_source_coverage
                .as_ref()
                .map(|coverage| coverage.source.source_id.as_str())
                .ok_or_else(|| invalid_result("extract manifest has no full-source identity"))?;
            let digest = source_id
                .strip_prefix("sha256:")
                .filter(|digest| bounded::is_lowercase_sha256(digest))
                .ok_or_else(|| invalid_result("extract manifest has no strong source SHA-256"))?;
            Ok(SourceFacts {
                complete,
                source_sha256s: vec![Some(digest.to_owned())],
                source_identity_sha256: Some(digest.to_owned()),
            })
        }
        ResultKind::Refine => {
            let complete = raw
                .complete
                .ok_or_else(|| invalid_result("refine manifest has no completion status"))?;
            let sources = raw
                .sources
                .as_ref()
                .ok_or_else(|| invalid_result("refine manifest has no source identities"))?;
            if sources.is_empty() {
                return Err(invalid_result("refine manifest has no source identities").into());
            }
            let digests = sources
                .iter()
                .map(|source| source.sha256.clone())
                .collect::<Vec<_>>();
            let identity_sources = sources
                .iter()
                .map(|source| {
                    source
                        .sha256
                        .as_deref()
                        .map(|digest| (source.byte_length, digest))
                })
                .collect::<Option<Vec<_>>>();
            let source_identity_sha256 = if let Some(identity_sources) = identity_sources {
                if raw.schema_version != 1 {
                    return Err(invalid_result(
                        "refine manifest schema does not match its source identities",
                    )
                    .into());
                }
                Some(crate::refine::refine_source_identity_sha256(
                    identity_sources,
                )?)
            } else {
                if complete || raw.schema_version != 2 {
                    return Err(invalid_result("complete refinement has an unread source").into());
                }
                None
            };
            Ok(SourceFacts {
                complete,
                source_sha256s: digests,
                source_identity_sha256,
            })
        }
    }
}

pub(super) fn validate_artifacts(
    artifacts: Vec<ManifestArtifact>,
) -> Result<Vec<ManifestArtifact>, Box<dyn Error>> {
    let mut names = BTreeSet::new();
    for artifact in &artifacts {
        if !is_safe_flat_file_name(&artifact.file)
            || matches!(
                artifact.file.as_str(),
                MANIFEST_FILE
                    | SUMMARY_FILE
                    | EVIDENCE_FILE
                    | GZIP_EVIDENCE_FILE
                    | LIMITATIONS_FILE
            )
            || !names.insert(artifact.file.as_str())
        {
            return Err(
                invalid_result("result manifest has an unsafe or duplicate artifact name").into(),
            );
        }
        if artifact
            .sha256
            .as_deref()
            .is_some_and(|digest| !bounded::is_lowercase_sha256(digest))
        {
            return Err(
                invalid_result("result manifest contains an invalid artifact SHA-256").into(),
            );
        }
    }
    Ok(artifacts)
}

pub(super) fn evidence_file(
    raw: &RawManifest,
    kind: ResultKind,
) -> Result<Option<String>, Box<dyn Error>> {
    if kind == ResultKind::Refine {
        if raw.evidence.is_some() {
            return Err(
                invalid_result("refine manifest declares an extraction evidence sidecar").into(),
            );
        }
        return Ok(None);
    }

    let file = raw
        .evidence
        .as_ref()
        .map_or(EVIDENCE_FILE, |evidence| evidence.file.as_str());
    if !matches!(file, EVIDENCE_FILE | GZIP_EVIDENCE_FILE) {
        return Err(
            invalid_result("extract manifest declares an unsupported evidence sidecar").into(),
        );
    }
    Ok(Some(file.to_owned()))
}

pub(super) fn validate_receipt(
    receipt: &ResultReceipt,
    manifest: &OwnedManifest,
    kind: ResultKind,
) -> Result<(), Box<dyn Error>> {
    let schema_version = if manifest.source_identity_sha256.is_some() {
        1
    } else {
        2
    };
    if receipt.schema_version != schema_version || receipt.identity.kind != kind {
        return Err(
            actionable_conflict("result receipt is incompatible with this workflow").into(),
        );
    }
    if receipt.complete != manifest.complete
        || receipt.source_sha256s != manifest.source_sha256s
        || receipt.source_identity_sha256 != manifest.source_identity_sha256
    {
        return Err(invalid_result("result receipt does not match its generating manifest").into());
    }
    validate_source_receipt(
        &receipt.identity.source,
        receipt.source_identity_sha256.as_deref(),
    )?;

    let mut output_stamps = BTreeMap::new();
    for stamp in &receipt.output_files {
        if !is_safe_flat_file_name(&stamp.file)
            || stamp.file == MANIFEST_FILE
            || stamp
                .sha256
                .as_deref()
                .is_some_and(|digest| !bounded::is_lowercase_sha256(digest))
            || output_stamps.insert(stamp.file.as_str(), stamp).is_some()
        {
            return Err(invalid_result("result receipt contains an unsafe output stamp").into());
        }
    }
    let allowed_output_names = expected_names(kind, manifest);
    if !output_stamps
        .keys()
        .all(|name| *name != MANIFEST_FILE && allowed_output_names.contains(name))
        || !allowed_output_names
            .iter()
            .filter(|name| !matches!(**name, MANIFEST_FILE | LIMITATIONS_FILE))
            .all(|name| output_stamps.contains_key(name))
    {
        return Err(invalid_result("result receipt contains an undeclared output file").into());
    }
    for artifact in &manifest.artifacts {
        let stamp = output_stamps
            .get(artifact.file.as_str())
            .ok_or_else(|| invalid_result("result receipt is missing a declared artifact"))?;
        if stamp.sha256.is_none() {
            return Err(invalid_result("result receipt has no artifact SHA-256").into());
        }
        if stamp.byte_length != artifact.byte_length
            || artifact
                .sha256
                .as_ref()
                .is_some_and(|digest| Some(digest) != stamp.sha256.as_ref())
        {
            return Err(invalid_result(
                "result receipt disagrees with an artifact manifest record",
            )
            .into());
        }
    }
    Ok(())
}

pub(in crate::result_directory) fn source_matches_manifest_digest(
    source: &SourceIdentity,
    source_identity_sha256: Option<&str>,
) -> bool {
    matches!(
        (source, source_identity_sha256),
        (SourceIdentity::Unavailable, None) | (SourceIdentity::Fast(_), Some(_))
    ) || matches!(
        (source, source_identity_sha256),
        (SourceIdentity::Sha256(digest), Some(expected)) if digest == expected
    )
}

fn validate_source_receipt(
    source: &SourceIdentity,
    source_identity_sha256: Option<&str>,
) -> Result<(), Box<dyn Error>> {
    if source_matches_manifest_digest(source, source_identity_sha256) {
        Ok(())
    } else {
        Err(invalid_result("result identity disagrees with its manifest source SHA-256").into())
    }
}

pub(super) fn validate_directory_entries(
    prepared: &publish::PreparedDirectoryReplacement,
    kind: ResultKind,
    manifest: &OwnedManifest,
    receipt: Option<&ResultReceipt>,
) -> Result<(), Box<dyn Error>> {
    use publish::DirectoryEntryKind;

    let entries = prepared.entries(MAX_DIRECTORY_ENTRIES)?;
    let iter = entries.into_iter().map(|entry| {
        let name = entry
            .relative_path
            .to_str()
            .ok_or_else(|| invalid_result("result directory contains a non-UTF-8 file name"))?
            .to_owned();
        let valid = entry.relative_path.components().count() == 1
            && entry.kind == DirectoryEntryKind::File
            && entry.link_count == 1;
        Ok((name, valid, entry.length))
    });
    validate_entries(iter, kind, manifest, receipt)?;
    prepared.check_location()?;
    Ok(())
}

pub(super) fn validate_staged_entries(
    path: &Path,
    kind: ResultKind,
    manifest: &OwnedManifest,
    receipt: Option<&ResultReceipt>,
) -> Result<Vec<String>, Box<dyn Error>> {
    let iter = fs::read_dir(path)?.map(|entry| {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| invalid_result("result directory contains a non-UTF-8 file name"))?;
        let metadata = fs::symlink_metadata(entry.path())?;
        let valid = metadata.file_type().is_file() && stamp::single_link(&metadata);
        Ok((name, valid, metadata.len()))
    });
    validate_entries(iter, kind, manifest, receipt)
}

fn validate_entries(
    entries: impl Iterator<Item = Result<(String, bool, u64), Box<dyn Error>>>,
    kind: ResultKind,
    manifest: &OwnedManifest,
    receipt: Option<&ResultReceipt>,
) -> Result<Vec<String>, Box<dyn Error>> {
    let mut expected = expected_names(kind, manifest);
    if let Some(receipt) = receipt {
        expected.extend(receipt.output_files.iter().map(|stamp| stamp.file.as_str()));
    }
    let mut observed = BTreeSet::new();
    let artifacts = manifest
        .artifacts
        .iter()
        .map(|artifact| (artifact.file.as_str(), artifact))
        .collect::<BTreeMap<_, _>>();
    let stamps = receipt.map(|receipt| {
        receipt
            .output_files
            .iter()
            .map(|stamp| (stamp.file.as_str(), stamp))
            .collect::<BTreeMap<_, _>>()
    });
    for entry in entries {
        let (name, valid_file, length) = entry?;
        if !valid_file || !is_safe_flat_file_name(&name) || !expected.contains(name.as_str()) {
            return Err(actionable_conflict(
                "result directory contains an unexpected, unsafe, linked, or nested entry",
            )
            .into());
        }
        if let Some(artifact) = artifacts.get(name.as_str())
            && artifact.byte_length != length
        {
            return Err(
                invalid_result("artifact length does not match its manifest record").into(),
            );
        }
        if let Some(stamp) = stamps.as_ref().and_then(|stamps| stamps.get(name.as_str()))
            && stamp.byte_length != length
        {
            return Err(invalid_result("output length does not match its stored receipt").into());
        }
        if !observed.insert(name) {
            return Err(actionable_conflict(
                "result directory contains an unexpected, unsafe, linked, or nested entry",
            )
            .into());
        }
    }
    if !expected_names(kind, manifest)
        .iter()
        .filter(|name| **name != LIMITATIONS_FILE)
        .all(|name| observed.contains(*name))
    {
        return Err(invalid_result("result directory is missing a declared output file").into());
    }
    observed.remove(MANIFEST_FILE);
    if let Some(receipt) = receipt
        && (receipt.output_files.len() != observed.len()
            || !receipt
                .output_files
                .iter()
                .all(|stamp| observed.contains(stamp.file.as_str())))
    {
        return Err(
            invalid_result("result receipt does not cover the exact output file set").into(),
        );
    }
    Ok(observed.into_iter().collect())
}

fn expected_names(kind: ResultKind, manifest: &OwnedManifest) -> BTreeSet<&str> {
    let mut expected = BTreeSet::from([MANIFEST_FILE, SUMMARY_FILE, LIMITATIONS_FILE]);
    if kind == ResultKind::Extract
        && let Some(file) = manifest.evidence_file.as_deref()
    {
        expected.insert(file);
    }
    expected.extend(
        manifest
            .artifacts
            .iter()
            .map(|artifact| artifact.file.as_str()),
    );
    expected
}
