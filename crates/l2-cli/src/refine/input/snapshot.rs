//! Snapshot reading, cancellable readers, metadata fingerprints, and directory anchoring

use super::super::{analysis_memory, invalid_input, read_budget::SourceReadBudget};
use super::{
    InputManifestArtifact, InputPath, InputSet, InputSpec, MAX_MANIFEST_ARTIFACTS, SourcePlan,
};
use l2_workbench::{
    job::{Counter, Job, MemoryLease},
    sha256,
};
use serde::Serialize;
use std::{
    error::Error,
    fs::{File, Metadata},
    io::{self, Read, Seek, SeekFrom},
};

#[cfg(not(target_os = "linux"))]
use std::path::Path;
#[cfg(target_os = "linux")]
use std::{fs, path::PathBuf};

#[cfg(target_os = "linux")]
pub(super) struct DirectoryAnchor {
    descriptor: rustix::fd::OwnedFd,
    pub(super) path: PathBuf,
    device: u64,
    inode: u64,
}

#[cfg(target_os = "linux")]
impl DirectoryAnchor {
    pub(super) fn open(path: PathBuf) -> Result<Self, Box<dyn Error>> {
        use rustix::fs::{Mode, OFlags, fstat, open};
        use std::os::unix::fs::MetadataExt;

        let descriptor = open(
            path.as_path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )?;
        let opened = fstat(&descriptor)?;
        let named = fs::symlink_metadata(&path)?;
        if !named.is_dir() || opened.st_dev != named.dev() || opened.st_ino != named.ino() {
            return Err(invalid_input("input directory changed while it was opened"));
        }
        Ok(Self {
            descriptor,
            path,
            device: opened.st_dev,
            inode: opened.st_ino,
        })
    }

    pub(super) fn check_location(&self) -> Result<(), Box<dyn Error>> {
        use std::os::unix::fs::MetadataExt;
        let named = fs::symlink_metadata(&self.path)?;
        if !named.is_dir() || named.dev() != self.device || named.ino() != self.inode {
            return Err(invalid_input("input directory changed during refinement"));
        }
        Ok(())
    }
}

pub(in crate::refine) struct CancellableReader<'a, R> {
    pub(super) inner: R,
    pub(super) job: &'a Job,
    pub(super) charge_source_reads: bool,
}

impl<'a, R> CancellableReader<'a, R> {
    pub(in crate::refine) const fn new(inner: R, job: &'a Job) -> Self {
        Self {
            inner,
            job,
            charge_source_reads: true,
        }
    }

    pub(super) fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read> Read for CancellableReader<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        const MAX_READ_BYTES: usize = 64 * 1024;
        self.job.check_cancelled().map_err(io::Error::other)?;
        if !self.charge_source_reads {
            return self.inner.read(buffer);
        }
        let length = buffer.len().min(MAX_READ_BYTES);
        let part = buffer
            .get_mut(..length)
            .ok_or_else(|| io::Error::other("input read buffer is invalid"))?;
        let count = self.inner.read(part)?;
        record_source_read(self.job, count)?;
        Ok(count)
    }
}

impl<R: Seek> Seek for CancellableReader<'_, R> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.job.check_cancelled().map_err(io::Error::other)?;
        self.inner.seek(position)
    }
}

pub(super) fn record_source_read(job: &Job, count: usize) -> io::Result<()> {
    job.increment(
        Counter::SourceReadBytes,
        u64::try_from(count).map_err(io::Error::other)?,
    )
    .map_err(io::Error::other)
}

impl<R: MetadataReader> MetadataReader for CancellableReader<'_, R> {
    fn file_metadata(&self) -> io::Result<Metadata> {
        self.inner.file_metadata()
    }
}

pub(super) fn check_meta(
    file: &File,
    expected: &MetadataFingerprint,
    message: &'static str,
) -> Result<(), Box<dyn Error>> {
    if &metadata_fingerprint(&file.metadata()?) != expected {
        return Err(invalid_input(message));
    }
    Ok(())
}

pub(super) fn read_len_with_eof(
    length: usize,
    message: &'static str,
) -> Result<u64, Box<dyn Error>> {
    u64::try_from(length)?
        .checked_add(1)
        .ok_or_else(|| invalid_input(message))
}

pub(super) fn copy_precharged_str(
    value: &str,
    memory: &mut MemoryLease,
) -> Result<String, Box<dyn Error>> {
    let mut copy = String::new();
    copy.try_reserve_exact(value.len())?;
    analysis_memory::charge(memory, copy.capacity() - value.len())?;
    copy.push_str(value);
    Ok(copy)
}

pub(super) fn checked_length(
    metadata: &Metadata,
    expected_length: Option<usize>,
    maximum: usize,
) -> Result<usize, Box<dyn Error>> {
    if !metadata.is_file() {
        return Err(invalid_input("input artifact is not a regular file"));
    }
    let length = usize::try_from(metadata.len())?;
    if length > maximum {
        return Err(invalid_input(
            "input artifact exceeds the configured analysis file limit",
        ));
    }
    if expected_length.is_some_and(|expected| expected != length) {
        return Err(invalid_input("artifact length does not match its manifest"));
    }
    Ok(length)
}

pub(super) fn checked_total(
    total: usize,
    length: usize,
    maximum: usize,
) -> Result<usize, Box<dyn Error>> {
    let total = total
        .checked_add(length)
        .ok_or_else(|| invalid_input("input source byte total overflows"))?;
    if total > maximum {
        return Err(invalid_input(
            "manifest input bytes exceed the configured recovery memory limit",
        ));
    }
    Ok(total)
}

pub(super) fn open_identity_source(
    input_set: &InputSet,
    spec: &InputSpec,
) -> Result<File, Box<dyn Error>> {
    match &spec.path {
        InputPath::Direct(path) => Ok(crate::input::regular_no_follow(path)?.into_inner()),
        InputPath::ManifestMember => {
            #[cfg(target_os = "linux")]
            {
                read_directory_file(input_set, &spec.label)
            }
            #[cfg(not(target_os = "linux"))]
            {
                Ok(read_directory_file(input_set, &spec.label)?.into_inner())
            }
        }
    }
}

pub(in crate::refine) fn read_snapshot(
    file: impl Read + MetadataReader,
    maximum: usize,
    expected_length: Option<usize>,
    expected_sha256: Option<&str>,
) -> Result<(Vec<u8>, String), Box<dyn Error>> {
    read_snapshot_inner(
        file,
        maximum,
        expected_length,
        expected_sha256,
        None,
        || Ok(()),
    )
}

// The caller retains this charge with the returned buffers and rolls it back after errors
pub(in crate::refine) fn read_snapshot_with_memory(
    file: impl Read + MetadataReader,
    maximum: usize,
    expected_length: Option<usize>,
    expected_sha256: Option<&str>,
    memory: &mut MemoryLease,
) -> Result<(Vec<u8>, String), Box<dyn Error>> {
    read_snapshot_inner(
        file,
        maximum,
        expected_length,
        expected_sha256,
        Some(memory),
        || Ok(()),
    )
}

pub(in crate::refine) fn read_snapshot_bytes_with_memory(
    file: impl Read + MetadataReader,
    maximum: usize,
    expected_length: Option<usize>,
    memory: &mut MemoryLease,
) -> Result<Vec<u8>, Box<dyn Error>> {
    read_snapshot_bytes_inner(file, maximum, expected_length, Some(memory), 0, || Ok(()))
}

pub(super) fn read_snapshot_inner(
    file: impl Read + MetadataReader,
    maximum: usize,
    expected_length: Option<usize>,
    expected_sha256: Option<&str>,
    memory: Option<&mut MemoryLease>,
    before_read: impl FnOnce() -> Result<(), Box<dyn Error>>,
) -> Result<(Vec<u8>, String), Box<dyn Error>> {
    // Reserve 128 extra bytes so the byte copy and digest string may coexist until returned
    let bytes =
        read_snapshot_bytes_inner(file, maximum, expected_length, memory, 128, before_read)?;
    let digest = sha256(&bytes);
    if expected_sha256.is_some_and(|expected| expected != digest) {
        return Err(invalid_input("artifact hash does not match its manifest"));
    }
    Ok((bytes, digest))
}

fn read_snapshot_bytes_inner(
    mut file: impl Read + MetadataReader,
    maximum: usize,
    expected_length: Option<usize>,
    mut memory: Option<&mut MemoryLease>,
    extra_charge: usize,
    before_read: impl FnOnce() -> Result<(), Box<dyn Error>>,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let before = file.file_metadata()?;
    let length = checked_length(&before, expected_length, maximum)?;

    if let Some(lease) = memory.as_deref_mut() {
        let requested = length
            .checked_add(extra_charge)
            .ok_or("snapshot memory size overflows")?;
        analysis_memory::charge(lease, requested)?;
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|_| io::Error::other("input artifact allocation failed"))?;
    if let Some(lease) = memory {
        analysis_memory::charge(lease, bytes.capacity() - length)?;
    }
    // Allocation refusal must not consume source-read capacity
    before_read()?;
    bytes.resize(length, 0);
    if let Err(error) = file.read_exact(&mut bytes) {
        if error.kind() != io::ErrorKind::UnexpectedEof {
            return Err(error.into());
        }
        return Err(invalid_input(
            "input artifact length changed while it was read",
        ));
    }
    let mut extra = [0_u8; 1];
    if file.read(&mut extra)? != 0 {
        return Err(invalid_input(
            "input artifact length changed while it was read",
        ));
    }
    let after = file.file_metadata()?;
    if metadata_fingerprint(&before) != metadata_fingerprint(&after) {
        return Err(invalid_input("input artifact changed while it was read"));
    }
    Ok(bytes)
}

pub(in crate::refine) trait MetadataReader {
    fn file_metadata(&self) -> io::Result<Metadata>;
}

impl MetadataReader for crate::input::InputFile {
    fn file_metadata(&self) -> io::Result<Metadata> {
        self.metadata()
    }
}

impl MetadataReader for File {
    fn file_metadata(&self) -> io::Result<Metadata> {
        self.metadata()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub(super) struct MetadataFingerprint {
    length: u64,
    #[cfg(not(unix))]
    modified: Option<std::time::SystemTime>,
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    #[cfg(unix)]
    modified_seconds: i64,
    #[cfg(unix)]
    modified_nanoseconds: i64,
    #[cfg(unix)]
    changed_seconds: i64,
    #[cfg(unix)]
    changed_nanoseconds: i64,
}

pub(super) fn metadata_fingerprint(metadata: &Metadata) -> MetadataFingerprint {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;

    MetadataFingerprint {
        length: metadata.len(),
        #[cfg(not(unix))]
        modified: metadata.modified().ok(),
        #[cfg(unix)]
        device: metadata.dev(),
        #[cfg(unix)]
        inode: metadata.ino(),
        #[cfg(unix)]
        modified_seconds: metadata.mtime(),
        #[cfg(unix)]
        modified_nanoseconds: metadata.mtime_nsec(),
        #[cfg(unix)]
        changed_seconds: metadata.ctime(),
        #[cfg(unix)]
        changed_nanoseconds: metadata.ctime_nsec(),
    }
}

pub(super) fn read_directory_member(
    #[cfg(target_os = "linux")] directory: &DirectoryAnchor,
    #[cfg(not(target_os = "linux"))] directory: &Path,
    name: &str,
    maximum: usize,
    budget: &SourceReadBudget,
    job: &Job,
    memory: &mut MemoryLease,
) -> Result<(Vec<u8>, String), Box<dyn Error>> {
    #[cfg(target_os = "linux")]
    let file = open_directory_member(directory, name)?;
    #[cfg(not(target_os = "linux"))]
    let file = crate::input::regular_no_follow(&directory.join(name))?;
    let length = checked_length(&file.file_metadata()?, None, maximum)?;
    read_manifest_snapshot(file, length, maximum, budget, job, memory)
}

fn read_manifest_snapshot(
    file: impl Read + MetadataReader,
    length: usize,
    maximum: usize,
    budget: &SourceReadBudget,
    job: &Job,
    memory: &mut MemoryLease,
) -> Result<(Vec<u8>, String), Box<dyn Error>> {
    // Bound both the raw manifest and its parsed source records before reading
    let records = (length / 2 + 1).min(MAX_MANIFEST_ARTIFACTS);
    let record_size = std::mem::size_of::<InputSpec>()
        + std::mem::size_of::<InputManifestArtifact>()
        + std::mem::size_of::<SourcePlan>()
        + 128;
    let allowance = length
        .checked_mul(4)
        .and_then(|bytes| {
            records
                .checked_mul(record_size)
                .and_then(|extra| bytes.checked_add(extra))
        })
        .and_then(|bytes| bytes.checked_add(1024))
        .ok_or_else(|| invalid_input("manifest memory allowance overflows"))?;
    analysis_memory::charge(memory, allowance)?;
    budget.reserve(read_len_with_eof(length, "manifest read length overflows")?)?;
    read_snapshot(
        CancellableReader::new(file, job),
        maximum,
        Some(length),
        None,
    )
}

#[cfg(target_os = "linux")]
pub(super) fn read_directory_file(
    input_set: &InputSet,
    name: &str,
) -> Result<File, Box<dyn Error>> {
    let directory = input_set
        .directory
        .as_ref()
        .ok_or_else(|| invalid_input("manifest member has no anchored input directory"))?;
    open_directory_member(directory, name).map_err(Into::into)
}

#[cfg(not(target_os = "linux"))]
pub(super) fn read_directory_file(
    input_set: &InputSet,
    name: &str,
) -> Result<crate::input::InputFile, Box<dyn Error>> {
    let directory = input_set
        .directory
        .as_ref()
        .ok_or_else(|| invalid_input("manifest member has no input directory"))?;
    let path = directory.join(name);
    Ok(crate::input::regular_no_follow(&path)?)
}

#[cfg(target_os = "linux")]
fn open_directory_member(directory: &DirectoryAnchor, name: &str) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags, openat};
    use std::ffi::OsStr;

    let descriptor = openat(
        &directory.descriptor,
        OsStr::new(name),
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )?;
    Ok(File::from(descriptor))
}
