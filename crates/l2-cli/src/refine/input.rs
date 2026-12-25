//! Secure bounded source admission for standalone files and artifact manifests

mod identity;
mod range;
mod snapshot;

#[cfg(test)]
#[path = "../../tests/refine/input_memory.rs"]
mod tests;

#[cfg(test)]
use identity::read_memory_source;
#[cfg(test)]
pub(super) use identity::read_sources_with_test_budget;
pub(super) use identity::{
    FingerprintedSources, fingerprint_sources, read_sources, strong_source_identity,
};
pub(super) use range::{AdmittedPngBoundary, RangeAnalysis, RangeSource, stream_error};
pub(super) use snapshot::{
    CancellableReader, read_snapshot_bytes_with_memory, read_snapshot_with_memory,
};

use super::{
    invalid_input,
    read_budget::{SourceReadBudget, analysis_reservation},
};
use crate::safe_filename::is_safe_flat_file_name;
use l2_workbench::job::{Job, MemoryBudget, MemoryClass, MemoryLease, cache::SourceFingerprint};
#[cfg(test)]
use range::{
    AdmittedArchiveProbe, ObservedArchiveEnds, analyze_source_stream, source_zip_candidates,
};
use serde::Deserialize;
use serde::de::{self, SeqAccess, Visitor};
use sha2::{Digest, Sha256};
#[cfg(target_os = "linux")]
use snapshot::DirectoryAnchor;
use snapshot::{
    MetadataFingerprint, MetadataReader, check_meta, checked_length, metadata_fingerprint,
    open_identity_source, read_directory_file, read_directory_member, read_len_with_eof,
    read_snapshot,
};
use std::{
    cell::Cell,
    collections::HashSet,
    error::Error,
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

const MAX_MANIFEST_BYTES: usize = 8 * 1024 * 1024;
const MAX_MANIFEST_ARTIFACTS: usize = 4_096;

pub(super) struct InputSet {
    sources: Vec<InputSpec>,
    plans: Vec<SourcePlan>,
    budget: SourceReadBudget,
    extra_read_bytes: Cell<u64>,
    publication_recheck_held: Cell<bool>,
    manifest_read_bytes: u64,
    manifest_sha256: Option<String>,
    memory: MemoryBudget,
    #[cfg(target_os = "linux")]
    directory: Option<DirectoryAnchor>,
    #[cfg(not(target_os = "linux"))]
    directory: Option<PathBuf>,
    _metadata_memory: MemoryLease,
}

struct SourcePlan {
    length: usize,
    metadata: MetadataFingerprint,
    omission: Option<ReadOmission>,
}

impl InputSet {
    pub(super) const fn extra_read_bytes(&self) -> u64 {
        self.extra_read_bytes.get()
    }

    fn hold_extra_reads(&self, bytes: u64) -> bool {
        let Some(remaining) = self.extra_read_bytes.get().checked_sub(bytes) else {
            return false;
        };
        self.extra_read_bytes.set(remaining);
        true
    }

    pub(super) fn reserve_extra_reads(&self, bytes: u64) -> Result<bool, Box<dyn Error>> {
        if !self.hold_extra_reads(bytes) {
            return Ok(false);
        }
        self.budget.reserve(bytes)?;
        Ok(true)
    }

    fn publication_recheck_bytes(&self) -> Result<u64, Box<dyn Error>> {
        let samples = self
            .plans
            .iter()
            .filter(|plan| plan.omission.is_none())
            .try_fold(0_u64, |sum, plan| {
                sum.checked_add(SourceFingerprint::sample_read_bytes(
                    u64::try_from(plan.length).ok()?,
                ))
            })
            .ok_or_else(|| invalid_input("publication source recheck size overflows"))?;
        samples
            .checked_add(self.manifest_read_bytes)
            .ok_or_else(|| invalid_input("publication source recheck size overflows"))
    }

    fn reserve_source_output(&self, bytes: u64) -> Result<bool, Box<dyn Error>> {
        let recheck = if self.publication_recheck_held.get() {
            0
        } else {
            self.publication_recheck_bytes()?
        };
        let required = bytes
            .checked_add(recheck)
            .ok_or_else(|| invalid_input("source output read reservation overflows"))?;
        if required > self.extra_read_bytes() {
            return Ok(false);
        }
        if recheck > 0 {
            self.hold_extra_reads(recheck);
            self.publication_recheck_held.set(true);
        }
        self.reserve_extra_reads(bytes)
    }

    fn check_directory_location(&self) -> Result<(), Box<dyn Error>> {
        #[cfg(target_os = "linux")]
        if let Some(directory) = &self.directory {
            directory.check_location()?;
        }
        Ok(())
    }

    pub(super) fn write_file_artifact(
        &self,
        artifact: &super::file_artifact::FileArtifact,
        staging: &Path,
        job: &Job,
        buffer: &mut [u8],
    ) -> Result<(), Box<dyn Error>> {
        use super::file_artifact::FileBacking;
        if !is_safe_flat_file_name(&artifact.file_name) {
            return Err(invalid_input("artifact output name is unsafe"));
        }
        let spec = self
            .sources
            .get(artifact.source_index)
            .ok_or_else(|| invalid_input("artifact source index is missing"))?;
        let plan = self
            .plans
            .get(artifact.source_index)
            .ok_or_else(|| invalid_input("artifact source plan is missing"))?;
        let end = artifact
            .range
            .offset
            .checked_add(artifact.range.length)
            .ok_or_else(|| invalid_input("artifact range overflows"))?;
        if matches!(&artifact.backing, FileBacking::Source) && end > plan.length {
            return Err(invalid_input("artifact range exceeds its source"));
        }
        let source = open_identity_source(self, spec)?;
        check_meta(
            &source,
            &plan.metadata,
            "input artifact changed before publication",
        )?;
        let mut target = File::options()
            .write(true)
            .create_new(true)
            .open(staging.join(&artifact.file_name))?;
        let (backing_file, charge_reads) = match &artifact.backing {
            FileBacking::Source => (&source, true),
            FileBacking::Spool(spool) => (&spool.file, false),
        };
        let mut reader_file = backing_file;
        reader_file.seek(SeekFrom::Start(u64::try_from(artifact.range.offset)?))?;
        let mut reader = CancellableReader {
            inner: reader_file,
            job,
            charge_source_reads: charge_reads,
        };
        copy_verified_range(&mut reader, &mut target, artifact, buffer)?;
        let changed = "input artifact changed while it was published";
        check_meta(&source, &plan.metadata, changed)?;
        check_meta(&open_identity_source(self, spec)?, &plan.metadata, changed)?;
        self.check_directory_location()?;
        target.sync_all()?;
        Ok(())
    }
}

fn copy_verified_range(
    source: &mut impl Read,
    target: &mut File,
    artifact: &super::file_artifact::FileArtifact,
    buffer: &mut [u8],
) -> Result<(), Box<dyn Error>> {
    let mut digest = Sha256::new();
    let mut remaining = artifact.range.length;
    while remaining > 0 {
        let count = remaining.min(buffer.len());
        let part = buffer
            .get_mut(..count)
            .ok_or_else(|| invalid_input("source output buffer is invalid"))?;
        source.read_exact(part)?;
        target.write_all(part)?;
        digest.update(part);
        remaining -= count;
    }
    if l2_core::hex::encode_hex(&digest.finalize()) != artifact.sha256 {
        return Err(invalid_input("artifact changed while it was published"));
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) struct ReadOmission {
    pub(super) length: usize,
    pub(super) required: u64,
    pub(super) remaining: u64,
    pub(super) maximum: u64,
}

struct InputSpec {
    label: String,
    path: InputPath,
    expected_length: Option<usize>,
    expected_sha256: Option<String>,
}

enum InputPath {
    Direct(PathBuf),
    ManifestMember,
}

pub(super) struct LoadedSource {
    pub(super) label: String,
    pub(super) data: SourceData,
}

pub(super) struct LoadedSources {
    values: Vec<LoadedSource>,
    _metadata_memory: MemoryLease,
}

impl std::ops::Deref for LoadedSources {
    type Target = [LoadedSource];

    fn deref(&self) -> &Self::Target {
        &self.values
    }
}

pub(super) enum SourceData {
    Memory {
        bytes: Vec<u8>,
        sha256: String,
        _memory: Option<MemoryLease>,
    },
    File(RangeSource),
    Skipped(ReadOmission),
}

impl LoadedSource {
    pub(super) const fn length(&self) -> usize {
        match &self.data {
            SourceData::Memory { bytes, .. } => bytes.len(),
            SourceData::File(source) => source.length,
            SourceData::Skipped(omission) => omission.length,
        }
    }

    pub(super) fn bytes(&self) -> Option<&[u8]> {
        match &self.data {
            SourceData::Memory { bytes, .. } => Some(bytes),
            SourceData::File(_) | SourceData::Skipped(_) => None,
        }
    }

    pub(super) fn digest(&self) -> Option<&str> {
        match &self.data {
            SourceData::Memory { sha256, .. } => Some(sha256),
            SourceData::File(_) | SourceData::Skipped(_) => None,
        }
    }
}

#[derive(Deserialize)]
struct InputManifest {
    schema_version: u32,
    #[serde(deserialize_with = "deserialize_manifest_artifacts")]
    artifacts: Vec<InputManifestArtifact>,
}

#[derive(Deserialize)]
struct InputManifestArtifact {
    file: String,
    byte_length: usize,
    #[serde(default)]
    sha256: Option<String>,
}

fn deserialize_manifest_artifacts<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<InputManifestArtifact>, D::Error> {
    struct ArtifactsVisitor;
    impl<'de> Visitor<'de> for ArtifactsVisitor {
        type Value = Vec<InputManifestArtifact>;
        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a bounded artifact list")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Self::Value, A::Error> {
            let mut artifacts = Vec::new();
            while let Some(artifact) = sequence.next_element()? {
                if artifacts.len() >= MAX_MANIFEST_ARTIFACTS {
                    return Err(de::Error::custom(
                        "artifact manifest entry count exceeds the limit",
                    ));
                }
                artifacts.try_reserve(1).map_err(de::Error::custom)?;
                artifacts.push(artifact);
            }
            Ok(artifacts)
        }
    }
    deserializer.deserialize_seq(ArtifactsVisitor)
}

#[cfg(test)]
pub(super) fn prepare_input_set(path: &Path) -> Result<InputSet, Box<dyn Error>> {
    prepare_input_set_with_limit(
        path,
        u64::MAX,
        &Job::new("unlimited test input"),
        &MemoryBudget::new(u64::MAX),
    )
}

pub(super) fn prepare_input_set_with_limit(
    path: &Path,
    maximum: u64,
    job: &Job,
    memory: &MemoryBudget,
) -> Result<InputSet, Box<dyn Error>> {
    let budget = SourceReadBudget::new(maximum);
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Err(invalid_input("input path must not be a symbolic link"));
    }
    if metadata.is_dir() {
        let mut input = prepare_export_directory(path, budget, job, memory)?;
        plan_sources(&mut input)?;
        return Ok(input);
    }
    if !metadata.is_file() {
        return Err(invalid_input(
            "input must be a regular file or artifact directory",
        ));
    }

    let metadata_bytes = path
        .as_os_str()
        .as_encoded_bytes()
        .len()
        .checked_mul(2)
        .and_then(|bytes| bytes.checked_add(1024))
        .ok_or_else(|| invalid_input("input metadata size overflows"))?;
    let metadata_memory = memory.try_reserve(MemoryClass::Base, u64::try_from(metadata_bytes)?)?;
    let label = path.file_name().map_or_else(
        || String::from("input.bin"),
        |name| name.to_string_lossy().into_owned(),
    );
    let mut input = InputSet {
        sources: vec![InputSpec {
            label,
            path: InputPath::Direct(path.to_owned()),
            expected_length: None,
            expected_sha256: None,
        }],
        manifest_sha256: None,
        memory: memory.clone(),
        _metadata_memory: metadata_memory,
        plans: Vec::new(),
        budget,
        extra_read_bytes: Cell::new(0),
        publication_recheck_held: Cell::new(false),
        manifest_read_bytes: 0,
        directory: None,
    };
    plan_sources(&mut input)?;
    Ok(input)
}

fn prepare_export_directory(
    path: &Path,
    budget: SourceReadBudget,
    job: &Job,
    memory: &MemoryBudget,
) -> Result<InputSet, Box<dyn Error>> {
    // Keep the owned anchor path covered for the lifetime of the input set
    let path_bytes = path.as_os_str().as_encoded_bytes().len();
    let mut metadata_memory = memory.try_reserve(MemoryClass::Base, u64::try_from(path_bytes)?)?;
    let mut anchor_path = PathBuf::new();
    anchor_path.try_reserve_exact(path_bytes)?;
    metadata_memory.try_resize(u64::try_from(anchor_path.capacity())?)?;
    anchor_path.push(path);
    #[cfg(target_os = "linux")]
    let directory = DirectoryAnchor::open(anchor_path)?;
    #[cfg(not(target_os = "linux"))]
    let directory = anchor_path;

    let (manifest_bytes, manifest_sha256) = read_directory_member(
        &directory,
        "manifest.json",
        MAX_MANIFEST_BYTES,
        &budget,
        job,
        &mut metadata_memory,
    )?;
    let manifest_read_bytes =
        read_len_with_eof(manifest_bytes.len(), "manifest read length overflows")?;
    let manifest: InputManifest = serde_json::from_slice(&manifest_bytes)?;
    if !matches!(manifest.schema_version, 1 | 2) {
        return Err(invalid_input(
            "artifact manifest schema version is unsupported",
        ));
    }
    if manifest.artifacts.is_empty() || manifest.artifacts.len() > MAX_MANIFEST_ARTIFACTS {
        return Err(invalid_input(
            "artifact manifest entry count is outside its supported range",
        ));
    }

    let mut sources = Vec::new();
    sources
        .try_reserve_exact(manifest.artifacts.len())
        .map_err(|_| io::Error::other("manifest source allocation failed"))?;
    for artifact in manifest.artifacts {
        if !is_safe_flat_file_name(&artifact.file) {
            return Err(invalid_input(
                "artifact manifest contains an unsafe file name",
            ));
        }
        sources.push(InputSpec {
            label: artifact.file,
            path: InputPath::ManifestMember,
            expected_length: Some(artifact.byte_length),
            expected_sha256: artifact.sha256,
        });
    }
    let mut seen_files = HashSet::with_capacity(sources.len());
    for source in &sources {
        if !seen_files.insert(source.label.as_str()) {
            return Err(invalid_input("artifact manifest repeats a file name"));
        }
    }
    Ok(InputSet {
        sources,
        manifest_sha256: Some(manifest_sha256),
        memory: memory.clone(),
        _metadata_memory: metadata_memory,
        plans: Vec::new(),
        budget,
        extra_read_bytes: Cell::new(0),
        publication_recheck_held: Cell::new(false),
        manifest_read_bytes,
        directory: Some(directory),
    })
}

fn plan_sources(input_set: &mut InputSet) -> Result<(), Box<dyn Error>> {
    // Leave room for both manifest rechecks before admitting source reads
    let manifest_reserve = input_set
        .manifest_read_bytes
        .checked_mul(2)
        .ok_or_else(|| invalid_input("manifest read reservation overflows"))?;
    let mut available = input_set
        .budget
        .remaining()
        .checked_sub(manifest_reserve)
        .ok_or_else(|| invalid_input("source read limit cannot cover manifest rechecks"))?;
    let mut plans = Vec::new();
    plans.try_reserve_exact(input_set.sources.len())?;
    for spec in &input_set.sources {
        let file = open_identity_source(input_set, spec)?;
        let metadata = file.metadata()?;
        let length = checked_length(&metadata, spec.expected_length, usize::MAX)?;
        let length_u64 = u64::try_from(length)?;
        let required = analysis_reservation(length_u64);
        let omission = match required {
            Some(required) if required <= available => {
                available -= required;
                None
            }
            required => Some(ReadOmission {
                length,
                required: required.unwrap_or(u64::MAX),
                remaining: available,
                maximum: input_set.budget.maximum(),
            }),
        };
        plans.push(SourcePlan {
            length,
            metadata: metadata_fingerprint(&metadata),
            omission,
        });
    }
    input_set.plans = plans;
    input_set.extra_read_bytes.set(available);
    Ok(())
}

pub(super) fn ensure_manifest_unchanged(
    input_set: &InputSet,
    job: &Job,
) -> Result<(), Box<dyn Error>> {
    let Some(expected) = &input_set.manifest_sha256 else {
        return Ok(());
    };
    input_set.check_directory_location()?;
    let file = read_directory_file(input_set, "manifest.json")?;
    let metadata = file.file_metadata()?;
    let opened = metadata_fingerprint(&metadata);
    // The retained admission covers the original length, not a larger replacement
    let manifest_length = input_set.manifest_read_bytes - 1;
    if metadata.len() != manifest_length {
        return Err(invalid_input(
            "input artifact manifest changed during refinement",
        ));
    }
    input_set.budget.reserve(input_set.manifest_read_bytes)?;
    let (_, digest) = read_snapshot(
        CancellableReader::new(file, job),
        MAX_MANIFEST_BYTES,
        Some(usize::try_from(manifest_length)?),
        None,
    )?;
    let named = read_directory_file(input_set, "manifest.json")?;
    if &digest != expected || opened != metadata_fingerprint(&named.file_metadata()?) {
        return Err(invalid_input(
            "input artifact manifest changed during refinement",
        ));
    }
    input_set.check_directory_location()
}
