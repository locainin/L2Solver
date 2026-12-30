//! Bounded manifest file I/O, identity checks, and atomic receipt appending

use super::super::{bounded, stamp};
use super::{
    MANIFEST_BUFFER_BYTES, MANIFEST_FILE, MAX_MANIFEST_BYTES, ResultReceipt, invalid_result,
};
use crate::publish;
use l2_workbench::job::{Job, JobSnapshot, MemoryClass};
use serde::de::DeserializeOwned;
use std::{
    error::Error,
    fs,
    io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::Path,
};

pub(super) fn read_manifest_path<T: DeserializeOwned>(
    path: &Path,
    job: &Job,
) -> Result<T, Box<dyn Error>> {
    let manifest_path = path.join(MANIFEST_FILE);
    let file = stamp::open_regular_path(&manifest_path)?;
    let metadata = file.metadata()?;
    let (value, identity) = deserialize_limited_manifest(file, &metadata, MAX_MANIFEST_BYTES, job)?;
    let current = stamp::open_regular_path(&manifest_path)?;
    ensure_same_manifest_identity(
        identity,
        ManifestFileIdentity::from_metadata(&current.metadata()?)?,
    )?;
    Ok(value)
}

pub(super) fn deserialize_limited_manifest<T: DeserializeOwned>(
    mut file: fs::File,
    metadata: &fs::Metadata,
    maximum_bytes: u64,
    job: &Job,
) -> Result<(T, ManifestFileIdentity), Box<dyn Error>> {
    let before = ManifestFileIdentity::from_metadata(metadata)?;
    if before.length > maximum_bytes {
        return Err(invalid_result("result manifest exceeds the safe size limit").into());
    }
    let value = deserialize_manifest_value(&mut file, maximum_bytes, job)?;
    let after = ManifestFileIdentity::from_metadata(&file.metadata()?)?;
    ensure_same_manifest_identity(before, after)?;
    Ok((value, after))
}

pub(in crate::result_directory) fn deserialize_manifest_value<T: DeserializeOwned>(
    file: &mut impl Read,
    maximum_bytes: u64,
    job: &Job,
) -> Result<T, Box<dyn Error>> {
    job.check_cancelled()?;
    let read_limit = maximum_bytes
        .checked_add(1)
        .ok_or_else(|| invalid_result("result manifest size limit overflow"))?;
    let _memory = job
        .memory_budget()
        .map(|memory| memory.try_reserve(MemoryClass::Publication, MANIFEST_BUFFER_BYTES as u64))
        .transpose()?;
    let mut limited = (&mut *file).take(read_limit);
    let mut read_error = None;
    let parsed = crate::case_snapshot::with_cancellation(Some(job), |cancellation| {
        let reader = ManifestReader {
            input: &mut limited,
            error: &mut read_error,
        };
        let checked = cancellation.wrap(reader);
        let reader = BufReader::with_capacity(MANIFEST_BUFFER_BYTES, checked);
        let mut deserializer = serde_json::Deserializer::from_reader(reader);
        let value = T::deserialize(&mut deserializer)?;
        deserializer.end()?;
        Ok(value)
    });
    if let Some(error) = read_error {
        return Err(error.into());
    }
    let value = parsed?;
    if limited.limit() == 0 {
        return Err(invalid_result("result manifest exceeds the safe size limit").into());
    }
    Ok(value)
}

struct ManifestReader<'a, R> {
    input: R,
    error: &'a mut Option<io::Error>,
}

impl<R: Read> Read for ManifestReader<'_, R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        match self.input.read(bytes) {
            Err(error) if error.kind() != io::ErrorKind::Interrupted => {
                let kind = error.kind();
                *self.error = Some(error);
                Err(io::Error::from(kind))
            }
            result => result,
        }
    }
}

pub(in crate::result_directory) fn verify_named_manifest(
    prepared: &publish::PreparedDirectoryReplacement,
    expected: ManifestFileIdentity,
) -> Result<(), Box<dyn Error>> {
    // open_file already rechecks the directory location before opening the manifest
    let file = prepared.open_file(MANIFEST_FILE)?;
    let metadata = file.metadata()?;
    stamp::verify_reuse_file_permissions(prepared, &file, &metadata, MANIFEST_FILE)?;
    ensure_same_manifest_identity(expected, ManifestFileIdentity::from_metadata(&metadata)?)?;
    Ok(())
}

pub(in crate::result_directory) fn ensure_same_manifest_identity(
    expected: ManifestFileIdentity,
    actual: ManifestFileIdentity,
) -> io::Result<()> {
    if expected != actual {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "result manifest changed while it was parsed",
        ));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::result_directory) struct ManifestFileIdentity {
    length: u64,
    #[cfg(unix)]
    device_id: u64,
    #[cfg(unix)]
    file_id: u64,
    #[cfg(unix)]
    modified_seconds: i64,
    #[cfg(unix)]
    modified_nanoseconds: i64,
    #[cfg(unix)]
    changed_seconds: i64,
    #[cfg(unix)]
    changed_nanoseconds: i64,
    #[cfg(unix)]
    link_count: u64,
    #[cfg(not(unix))]
    modified: Option<std::time::SystemTime>,
}

impl ManifestFileIdentity {
    pub(in crate::result_directory) fn from_metadata(metadata: &fs::Metadata) -> io::Result<Self> {
        if !metadata.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "result manifest is not a regular file",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.nlink() != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "result manifest has multiple hard links",
                ));
            }
            Ok(Self {
                length: metadata.len(),
                device_id: metadata.dev(),
                file_id: metadata.ino(),
                modified_seconds: metadata.mtime(),
                modified_nanoseconds: metadata.mtime_nsec(),
                changed_seconds: metadata.ctime(),
                changed_nanoseconds: metadata.ctime_nsec(),
                link_count: metadata.nlink(),
            })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {
                length: metadata.len(),
                modified: metadata.modified().ok(),
            })
        }
    }
}

/// Atomically add the result receipt to a generated manifest without loading it all into memory
pub(in crate::result_directory) fn append_receipt(
    manifest_path: &Path,
    mut receipt: ResultReceipt,
    job: &Job,
) -> Result<(), Box<dyn Error>> {
    let mut source = stamp::open_regular_path(manifest_path)?;
    let source_len = source.metadata()?.len();
    if source_len == 0 || source_len > MAX_MANIFEST_BYTES {
        return Err(invalid_result("generated result manifest has an unsafe size").into());
    }
    let brace_offset = closing_brace_offset(&mut source, source_len, job)?;

    let temporary_path = manifest_path.with_extension("l2solver-tmp");
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options.mode(0o644);
    }
    let mut destination = options.open(&temporary_path)?;
    source.seek(SeekFrom::Start(0))?;
    let _memory = job
        .memory_budget()
        .map(|memory| memory.try_reserve(MemoryClass::Publication, MANIFEST_BUFFER_BYTES as u64))
        .transpose()?;
    crate::case_snapshot::with_cancellation(Some(job), |cancellation| {
        let mut input = cancellation.wrap((&mut source).take(brace_offset));
        let checked = cancellation.wrap(&mut destination);
        let mut output = BufWriter::with_capacity(MANIFEST_BUFFER_BYTES, checked);
        let copied = std::io::copy(&mut input, &mut output)?;
        if copied != brace_offset {
            return Err(
                invalid_result("generated result manifest changed while it was copied").into(),
            );
        }
        if !bounded::job_snapshot_fits(&receipt.job, job.memory_budget())? {
            // Stream the retained report once outside the bounded ownership receipt
            // Release its cohort allocation before requesting the smaller projection
            output.write_all(b",\"recovery_diagnostics\":")?;
            let diagnostics = std::mem::take(&mut receipt.job.recovery_transitions);
            serde_json::to_writer(&mut output, &diagnostics)?;
            drop(diagnostics);
            receipt.job = projected_snapshot(job)?;
        }
        output.write_all(b",\"l2solver_result\":")?;
        serde_json::to_writer(&mut output, &receipt)?;
        output.write_all(b"}\n")?;
        output.flush()?;
        Ok(())
    })?;
    destination.sync_all()?;
    drop(destination);
    job.check_cancelled()?;
    fs::rename(&temporary_path, manifest_path)?;
    Ok(())
}

fn projected_snapshot(job: &Job) -> Result<JobSnapshot, Box<dyn Error>> {
    for retain_cohorts in [true, false] {
        // Each projection records details omitted solely from the receipt
        let snapshot = job.result_snapshot(retain_cohorts)?;
        if bounded::job_snapshot_fits(&snapshot, job.memory_budget())? {
            return Ok(snapshot);
        }
    }
    Err(io::Error::other("job snapshot exceeds the result receipt limits").into())
}

fn closing_brace_offset(file: &mut fs::File, length: u64, job: &Job) -> io::Result<u64> {
    // Read small chunks from the tail to avoid 1-byte seek/read syscalls and re-reading '}'
    let mut buffer = [0_u8; 64];
    let mut end = length;
    while end != 0 {
        job.check_cancelled().map_err(io::Error::other)?;
        let chunk_len = usize::try_from(end.min(buffer.len() as u64)).unwrap_or(buffer.len());
        let start = end - chunk_len as u64;
        file.seek(SeekFrom::Start(start))?;
        let slice = buffer
            .get_mut(..chunk_len)
            .ok_or_else(|| io::Error::other("tail buffer slice out of range"))?;
        file.read_exact(slice)?;
        for (offset, &byte) in slice.iter().enumerate().rev() {
            if !byte.is_ascii_whitespace() {
                if byte != b'}' {
                    return Err(invalid_result(
                        "generated result manifest does not end with an object",
                    ));
                }
                return Ok(start + offset as u64);
            }
        }
        end = start;
    }
    Err(invalid_result("generated result manifest is empty"))
}
