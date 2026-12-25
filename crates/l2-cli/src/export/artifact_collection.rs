//! Disk-backed artifact files, exact-byte indexes, and streamed provenance

mod manifest_io;
mod model;
mod storage;

pub(super) use model::{
    AddOutcome, ArtifactCoverage, ArtifactLimits, ArtifactProvenance, OmissionReason,
};

use l2_workbench::job::MemoryBudget;
use model::{BoundedBuffer, IndexedArtifact, OmittedArtifactDetailRef, StoredProvenanceRecordRef};
use sha2::{Digest, Sha256};
use std::{
    error::Error,
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
};
#[cfg(test)]
use storage::read_chunk_or_eof;
use storage::{
    OpenFileCopyError, append_provenance_record, bump, encode_bounded, encode_provenance_record,
    file_matches_bytes, file_matches_open, invalid, next_entry_id, origin_index_contains,
    provenance_file_name, raw_json_value, scan_open_file, selection_string, valid_sha256,
    write_json_line,
};

const INDEX_DIRECTORY: &str = ".l2solver-artifact-index";

/// Stage exact bytes immediately and keep only a disk index and bounded counters in memory
pub(super) struct ArtifactCollection {
    staging: PathBuf,
    index: PathBuf,
    ordered_records_path: PathBuf,
    ordered_records: Option<io::BufWriter<File>>,
    omitted_records_path: PathBuf,
    omitted_records: Option<io::BufWriter<File>>,
    limits: ArtifactLimits,
    coverage: ArtifactCoverage,
}

impl ArtifactCollection {
    pub(super) fn new(staging: &Path, limits: ArtifactLimits) -> Result<Self, Box<dyn Error>> {
        if limits.artifacts == 0
            || limits.artifact_bytes == 0
            || limits.provenance_entries == 0
            || limits.provenance_bytes == 0
        {
            return Err(invalid("artifact export limits must be positive").into());
        }
        let index = staging.join(INDEX_DIRECTORY);
        fs::create_dir(&index)?;
        let ordered_records_path = index.join("ordered-artifacts.jsonl");
        let ordered_records = io::BufWriter::new(
            File::options()
                .write(true)
                .create_new(true)
                .open(&ordered_records_path)?,
        );
        let omitted_records_path = index.join("omitted-artifacts.jsonl");
        let omitted_records = io::BufWriter::new(
            File::options()
                .write(true)
                .create_new(true)
                .open(&omitted_records_path)?,
        );
        Ok(Self {
            staging: staging.to_owned(),
            index,
            ordered_records_path,
            ordered_records: Some(ordered_records),
            omitted_records_path,
            omitted_records: Some(omitted_records),
            limits,
            coverage: ArtifactCoverage::default(),
        })
    }

    pub(super) fn add_bytes(
        &mut self,
        bytes: &[u8],
        suggested_name: &str,
        provenance: &ArtifactProvenance,
        memory: Option<&MemoryBudget>,
    ) -> Result<AddOutcome, Box<dyn Error>> {
        let digest = l2_core::hex::encode_hex(&Sha256::digest(bytes));
        self.add_bytes_with_digest(bytes, &digest, suggested_name, provenance, memory)
    }

    pub(super) fn add_bytes_with_digest(
        &mut self,
        bytes: &[u8],
        digest: &str,
        suggested_name: &str,
        provenance: &ArtifactProvenance,
        memory: Option<&MemoryBudget>,
    ) -> Result<AddOutcome, Box<dyn Error>> {
        if !valid_sha256(digest) {
            return Err(invalid("artifact digest is malformed").into());
        }
        bump(&mut self.coverage.references_selected, 1)?;
        let length = u64::try_from(bytes.len())?;
        let bucket = self.bucket_path(length, digest);
        if let Some(record) =
            self.find_duplicate(&bucket, |path| file_matches_bytes(path, bytes))?
        {
            return self.record_duplicate(&bucket, &record, provenance, memory);
        }
        self.store_bytes(bytes, length, suggested_name, provenance, &bucket, memory)
    }

    /// Hash and stage one open `TShark` object without buffering it in memory
    pub(super) fn add_open_file(
        &mut self,
        source: &mut File,
        suggested_name: &str,
        provenance: &ArtifactProvenance,
        memory: Option<&MemoryBudget>,
    ) -> Result<AddOutcome, Box<dyn Error>> {
        bump(&mut self.coverage.references_selected, 1)?;
        let metadata = source.metadata()?;
        #[cfg(unix)]
        let single_link = std::os::unix::fs::MetadataExt::nlink(&metadata) == 1;
        #[cfg(not(unix))]
        let single_link = true;
        if !metadata.file_type().is_file() || !single_link {
            return self.omit_outcome(
                OmissionReason::UnreadableObject,
                metadata.len(),
                provenance,
                memory,
            );
        }
        let Ok((byte_length, digest)) = scan_open_file(source, None) else {
            return self.omit_outcome(
                OmissionReason::UnreadableObject,
                metadata.len(),
                provenance,
                memory,
            );
        };
        if byte_length != metadata.len() {
            return self.omit_outcome(
                OmissionReason::UnreadableObject,
                metadata.len(),
                provenance,
                memory,
            );
        }
        let bucket = self.bucket_path(byte_length, &digest);
        if let Some(record) =
            self.find_duplicate(&bucket, |path| file_matches_open(source, path))?
        {
            return self.record_duplicate(&bucket, &record, provenance, memory);
        }
        self.store_open_file(
            source,
            (byte_length, &digest),
            suggested_name,
            provenance,
            &bucket,
            memory,
        )
    }

    pub(super) fn record_omission(
        &mut self,
        reason: OmissionReason,
        candidate_bytes: u64,
    ) -> Result<(), Box<dyn Error>> {
        self.record_omissions(reason, 1, candidate_bytes)
    }

    pub(super) fn record_omissions(
        &mut self,
        reason: OmissionReason,
        count: u64,
        candidate_bytes: u64,
    ) -> Result<(), Box<dyn Error>> {
        bump(&mut self.coverage.references_selected, count)?;
        self.omit_references(reason, count, candidate_bytes)?;
        bump(&mut self.coverage.unidentified_omissions, count)?;
        Ok(())
    }

    fn omit_references(
        &mut self,
        reason: OmissionReason,
        count: u64,
        candidate_bytes: u64,
    ) -> Result<(), Box<dyn Error>> {
        bump(&mut self.coverage.references_omitted, count)?;
        bump(&mut self.coverage.candidate_bytes_omitted, candidate_bytes)?;
        let counter = match reason {
            OmissionReason::ArtifactCount => &mut self.coverage.count_limit_omissions,
            OmissionReason::ArtifactBytes => &mut self.coverage.artifact_byte_limit_omissions,
            OmissionReason::ProvenanceCount => &mut self.coverage.provenance_count_limit_omissions,
            OmissionReason::ProvenanceBytes => &mut self.coverage.provenance_byte_limit_omissions,
            OmissionReason::UnreadableObject => &mut self.coverage.unreadable_object_omissions,
        };
        bump(counter, count)?;
        Ok(())
    }

    pub(super) const fn coverage(&self) -> ArtifactCoverage {
        self.coverage
    }

    pub(super) fn next_file_number(&self) -> Result<u64, Box<dyn Error>> {
        self.coverage
            .references_selected
            .checked_add(1)
            .ok_or_else(|| invalid("artifact file number overflow").into())
    }

    pub(super) const fn remaining_provenance_entries(&self) -> u64 {
        self.limits
            .provenance_entries
            .saturating_sub(self.coverage.references_retained)
    }

    fn store_bytes(
        &mut self,
        bytes: &[u8],
        byte_length: u64,
        suggested_name: &str,
        provenance: &ArtifactProvenance,
        bucket: &Path,
        memory: Option<&MemoryBudget>,
    ) -> Result<AddOutcome, Box<dyn Error>> {
        let (canonical_origin, encoded) = encode_provenance_record(provenance, memory)?;
        if let Some(reason) = self.unique_omission_reason(byte_length, encoded.bytes.len()) {
            drop(canonical_origin);
            drop(encoded);
            return self.omit_outcome(reason, byte_length, provenance, memory);
        }

        let file_name = self.unique_file_name(suggested_name)?;
        let path = self.staging.join(&file_name);
        let mut file = File::options().write(true).create_new(true).open(&path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        self.record_new_file(
            bucket,
            file_name,
            byte_length,
            &provenance.category,
            &canonical_origin.bytes,
            &encoded.bytes,
        )?;
        Ok(AddOutcome::Stored)
    }

    fn store_open_file(
        &mut self,
        source: &mut File,
        identity: (u64, &str),
        suggested_name: &str,
        provenance: &ArtifactProvenance,
        bucket: &Path,
        memory: Option<&MemoryBudget>,
    ) -> Result<AddOutcome, Box<dyn Error>> {
        let (byte_length, digest) = identity;
        let (canonical_origin, encoded) = encode_provenance_record(provenance, memory)?;
        if let Some(reason) = self.unique_omission_reason(byte_length, encoded.bytes.len()) {
            drop(canonical_origin);
            drop(encoded);
            return self.omit_outcome(reason, byte_length, provenance, memory);
        }

        let file_name = self.unique_file_name(suggested_name)?;
        let path = self.staging.join(&file_name);
        let mut destination = File::options().write(true).create_new(true).open(&path)?;
        let unreadable = match scan_open_file(source, Some(&mut destination)) {
            Ok((copied_len, copied_digest)) => copied_len != byte_length || copied_digest != digest,
            Err(OpenFileCopyError::Source) => true,
            Err(OpenFileCopyError::Destination(error)) => {
                drop(destination);
                let _ = fs::remove_file(path);
                return Err(error.into());
            }
        };
        if unreadable {
            drop(destination);
            fs::remove_file(path)?;
            drop(canonical_origin);
            drop(encoded);
            return self.omit_outcome(
                OmissionReason::UnreadableObject,
                byte_length,
                provenance,
                memory,
            );
        }
        destination.sync_all()?;
        self.record_new_file(
            bucket,
            file_name,
            byte_length,
            &provenance.category,
            &canonical_origin.bytes,
            &encoded.bytes,
        )?;
        Ok(AddOutcome::Stored)
    }

    fn record_new_file(
        &mut self,
        bucket: &Path,
        file_name: String,
        byte_length: u64,
        category: &str,
        canonical_origin: &[u8],
        provenance_record: &[u8],
    ) -> Result<(), Box<dyn Error>> {
        fs::create_dir_all(bucket)?;
        let entry_id = next_entry_id(bucket)?;
        let record = IndexedArtifact {
            entry_id,
            file_name,
            bucket_name: bucket
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or("artifact index bucket name is unavailable")?
                .to_owned(),
            byte_length,
        };
        let record_path = Self::record_path(bucket, entry_id);
        write_json_line(&record_path, &record)?;
        let provenance_path = self.provenance_path(&record);
        let origin_directory = Self::origin_directory(bucket, entry_id);
        fs::create_dir(&origin_directory)?;
        append_provenance_record(
            &provenance_path,
            &origin_directory,
            canonical_origin,
            provenance_record,
            true,
        )?;
        let ordered = self
            .ordered_records
            .as_mut()
            .ok_or_else(|| invalid("artifact index is already closed"))?;
        serde_json::to_writer(&mut *ordered, &record)?;
        ordered.write_all(b"\n")?;
        // Flush each completed JSONL line so read-only index readers (`file_names`, `first_artifact_sample`) see it immediately
        ordered.flush()?;
        bump(&mut self.coverage.unique_artifacts_retained, 1)?;
        bump(&mut self.coverage.artifact_bytes_retained, byte_length)?;
        self.retain_provenance(provenance_record.len(), category)?;
        Ok(())
    }

    fn record_duplicate(
        &mut self,
        bucket: &Path,
        record: &IndexedArtifact,
        provenance: &ArtifactProvenance,
        memory: Option<&MemoryBudget>,
    ) -> Result<AddOutcome, Box<dyn Error>> {
        let canonical_origin = encode_bounded(&provenance.canonical_origin, memory)?;
        let path = bucket.join(provenance_file_name(record.entry_id));
        let origin_directory = Self::origin_directory(bucket, record.entry_id);
        let origin_index = Self::origin_index_path(&origin_directory, &canonical_origin.bytes);
        if origin_index_contains(&path, &origin_index, &canonical_origin.bytes)? {
            bump(&mut self.coverage.same_origin_references_suppressed, 1)?;
            return Ok(AddOutcome::SameOrigin);
        }
        let canonical_raw = raw_json_value(&canonical_origin.bytes)?;
        let encoded = encode_bounded(
            &StoredProvenanceRecordRef {
                canonical_origin: canonical_raw,
                provenance,
            },
            memory,
        )?;
        if let Some(reason) = self.provenance_omission_reason(encoded.bytes.len()) {
            drop(canonical_origin);
            drop(encoded);
            return self.omit_outcome(reason, record.byte_length, provenance, memory);
        }
        append_provenance_record(
            &path,
            &origin_directory,
            &canonical_origin.bytes,
            &encoded.bytes,
            false,
        )?;
        self.retain_provenance(encoded.bytes.len(), &provenance.category)?;
        bump(&mut self.coverage.duplicate_byte_references_grouped, 1)?;
        Ok(AddOutcome::Duplicate)
    }

    fn retain_provenance(
        &mut self,
        json_bytes: usize,
        category: &str,
    ) -> Result<(), Box<dyn Error>> {
        let byte_count = u64::try_from(json_bytes)?
            .checked_add(1)
            .ok_or("artifact provenance byte count overflow")?;
        bump(&mut self.coverage.references_retained, 1)?;
        bump(&mut self.coverage.provenance_bytes_retained, byte_count)?;
        let category_counter = match category {
            "native_http_body" => &mut self.coverage.native_http_body_references_retained,
            "native_ftp_candidate" => &mut self.coverage.native_ftp_candidate_references_retained,
            "recovered_artifact" => &mut self.coverage.recovered_artifact_references_retained,
            "tshark_object" => &mut self.coverage.tshark_object_references_retained,
            _ => return Ok(()),
        };
        bump(category_counter, 1)?;
        Ok(())
    }

    fn unique_omission_reason(
        &self,
        artifact_length: u64,
        provenance_length: usize,
    ) -> Option<OmissionReason> {
        if let Some(reason) = self.provenance_omission_reason(provenance_length) {
            return Some(reason);
        }
        if self.coverage.unique_artifacts_retained >= self.limits.artifacts {
            return Some(OmissionReason::ArtifactCount);
        }
        if artifact_length
            > self
                .limits
                .artifact_bytes
                .saturating_sub(self.coverage.artifact_bytes_retained)
        {
            return Some(OmissionReason::ArtifactBytes);
        }
        None
    }

    fn provenance_omission_reason(&self, json_length: usize) -> Option<OmissionReason> {
        if self.coverage.references_retained >= self.limits.provenance_entries {
            return Some(OmissionReason::ProvenanceCount);
        }
        // Treat overflow as exceeding the byte budget rather than silently admitting
        let Some(line_length) = u64::try_from(json_length)
            .ok()
            .and_then(|length| length.checked_add(1))
        else {
            return Some(OmissionReason::ProvenanceBytes);
        };
        (line_length
            > self
                .limits
                .provenance_bytes
                .saturating_sub(self.coverage.provenance_bytes_retained))
        .then_some(OmissionReason::ProvenanceBytes)
    }

    fn omit_outcome(
        &mut self,
        reason: OmissionReason,
        candidate_bytes: u64,
        provenance: &ArtifactProvenance,
        memory: Option<&MemoryBudget>,
    ) -> Result<AddOutcome, Box<dyn Error>> {
        self.omit_references(reason, 1, candidate_bytes)?;
        self.append_omission_detail(reason, candidate_bytes, provenance, memory)?;
        Ok(AddOutcome::Omitted(reason))
    }

    fn append_omission_detail(
        &mut self,
        reason: OmissionReason,
        candidate_bytes: u64,
        provenance: &ArtifactProvenance,
        memory: Option<&MemoryBudget>,
    ) -> Result<(), Box<dyn Error>> {
        if self.coverage.omission_details_retained >= self.limits.provenance_entries {
            bump(&mut self.coverage.omission_details_not_retained, 1)?;
            return Ok(());
        }
        let remaining = self
            .limits
            .provenance_bytes
            .checked_sub(self.coverage.omission_detail_bytes_retained)
            .ok_or_else(|| invalid("omission detail byte count exceeds its limit"))?;
        let maximum = usize::try_from(remaining.saturating_sub(1)).unwrap_or(usize::MAX);
        let archive_path = selection_string(provenance, "archive_path");
        let selected_file_name = selection_string(provenance, "selected_file_name");
        let archive_parent_node_id = provenance
            .selection
            .as_ref()
            .and_then(|selection| selection.get("archive_parent"))
            .and_then(|parent| parent.get("node_id"))
            .and_then(serde_json::Value::as_u64);
        let detail = OmittedArtifactDetailRef {
            reason: reason.manifest_name(),
            bytes: candidate_bytes,
            category: &provenance.category,
            case_id: provenance.case_id.as_deref(),
            selected_node_id: provenance.selected_node_id,
            validation_node_id: provenance.validation_node_id,
            extension_node_id: provenance.extension_node_id,
            archive_parent_node_id,
            archive_path,
            selected_file_name,
        };
        let mut encoded = BoundedBuffer::new(maximum, memory)?;
        if serde_json::to_writer(&mut encoded, &detail).is_err() {
            if let Some(error) = encoded.failure.take() {
                return Err(error);
            }
            bump(&mut self.coverage.omission_details_not_retained, 1)?;
            return Ok(());
        }
        let line_length = u64::try_from(encoded.bytes.len())?
            .checked_add(1)
            .ok_or("omission detail byte count overflow")?;
        let records = self
            .omitted_records
            .as_mut()
            .ok_or_else(|| invalid("artifact omission index is already closed"))?;
        records.write_all(&encoded.bytes)?;
        records.write_all(b"\n")?;
        bump(&mut self.coverage.omission_details_retained, 1)?;
        bump(
            &mut self.coverage.omission_detail_bytes_retained,
            line_length,
        )?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../tests/unit_extracted/export_artifact_collection.rs"]
mod regression_tests;
