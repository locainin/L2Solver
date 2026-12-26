//! Disk-backed provenance storage, origin deduplication, and exact-byte file comparison

use super::ArtifactCollection;
use super::model::{
    ArtifactProvenance, BoundedBuffer, IndexedArtifact, StoredProvenanceOrigin,
    StoredProvenanceRaw, StoredProvenanceRecordRef,
};
use l2_workbench::job::MemoryBudget;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    error::Error,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

pub(super) fn record_file_name(entry_id: u64) -> String {
    format!("entry-{entry_id:020}.record.json")
}

pub(super) fn provenance_file_name(entry_id: u64) -> String {
    format!("entry-{entry_id:020}.provenance.jsonl")
}

pub(super) fn next_entry_id(bucket: &Path) -> io::Result<u64> {
    let mut next = 0_u64;
    for entry in fs::read_dir(bucket)? {
        let file_name = entry?.file_name();
        let Some(stem) = file_name
            .to_str()
            .and_then(|name| name.strip_prefix("entry-"))
        else {
            continue;
        };
        let Some(digits) = stem.strip_suffix(".record.json") else {
            continue;
        };
        let Ok(id) = digits.parse::<u64>() else {
            continue;
        };
        next = next.max(id.checked_add(1).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "artifact index entry count overflow",
            )
        })?);
    }
    Ok(next)
}

pub(super) fn write_json_line(path: &Path, value: &impl Serialize) -> Result<(), Box<dyn Error>> {
    let file = File::options().write(true).create_new(true).open(path)?;
    let mut writer = io::BufWriter::new(file);
    serde_json::to_writer(&mut writer, value)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

pub(super) fn raw_json_value(bytes: &[u8]) -> Result<&serde_json::value::RawValue, Box<dyn Error>> {
    serde_json::from_slice(bytes).map_err(Into::into)
}

pub(super) fn encode_provenance_record(
    provenance: &ArtifactProvenance,
    memory: Option<&MemoryBudget>,
) -> Result<(BoundedBuffer, BoundedBuffer), Box<dyn Error>> {
    let canonical_origin = encode_bounded(&provenance.canonical_origin, memory)?;
    let canonical_raw = raw_json_value(&canonical_origin.bytes)?;
    let record = encode_bounded(
        &StoredProvenanceRecordRef {
            canonical_origin: canonical_raw,
            provenance,
        },
        memory,
    )?;
    Ok((canonical_origin, record))
}

pub(super) fn encode_bounded<T: Serialize + ?Sized>(
    value: &T,
    memory: Option<&MemoryBudget>,
) -> Result<BoundedBuffer, Box<dyn Error>> {
    let mut buffer = BoundedBuffer::new(usize::MAX, memory)?;
    buffer.encode(value)?;
    Ok(buffer)
}

pub(super) fn selection_string<'a>(
    provenance: &'a ArtifactProvenance,
    key: &str,
) -> Option<&'a str> {
    provenance
        .selection
        .as_ref()
        .and_then(|selection| selection.get(key))
        .and_then(serde_json::Value::as_str)
}

pub(super) fn append_provenance_record(
    provenance_path: &Path,
    origin_directory: &Path,
    canonical_origin: &[u8],
    provenance_record: &[u8],
    create_new: bool,
) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options
        .write(true)
        .append(!create_new)
        .create_new(create_new);
    let mut provenance_file = options.open(provenance_path)?;
    let offset = provenance_file.seek(SeekFrom::End(0))?;
    provenance_file.write_all(provenance_record)?;
    provenance_file.write_all(b"\n")?;

    let origin_index = ArtifactCollection::origin_index_path(origin_directory, canonical_origin);
    let mut index_file = OpenOptions::new()
        .append(true)
        .create(!create_new)
        .create_new(create_new)
        .open(origin_index)?;
    writeln!(index_file, "{offset}")?;
    Ok(())
}

pub(super) fn origin_index_contains(
    provenance_path: &Path,
    origin_index_path: &Path,
    expected: &[u8],
) -> io::Result<bool> {
    let index = match File::open(origin_index_path) {
        Ok(index) => index,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    let mut indexes = BufReader::new(index);
    let mut offset_text = String::new();
    let mut record = Vec::new();
    let mut provenance = File::open(provenance_path)?;
    loop {
        offset_text.clear();
        if indexes.read_line(&mut offset_text)? == 0 {
            return Ok(false);
        }
        let offset = offset_text
            .trim_end()
            .parse::<u64>()
            .map_err(|_| invalid("artifact origin index offset is malformed"))?;
        provenance.seek(SeekFrom::Start(offset))?;
        record.clear();
        if BufReader::new(&mut provenance).read_until(b'\n', &mut record)? == 0 {
            return Err(invalid(
                "artifact origin index points beyond provenance rows",
            ));
        }
        if record.last() == Some(&b'\n') {
            record.pop();
        }
        let stored: StoredProvenanceOrigin<'_> = serde_json::from_slice(&record)?;
        if stored.canonical_origin.get().as_bytes() == expected {
            return Ok(true);
        }
    }
}

pub(super) fn write_provenance_json_lines(
    output: &mut impl Write,
    path: &Path,
) -> Result<(), Box<dyn Error>> {
    let file = File::open(path)?;
    let mut lines = BufReader::new(file);
    let mut line = String::new();
    let mut first = true;
    loop {
        line.clear();
        if lines.read_line(&mut line)? == 0 {
            break;
        }
        // Stream the stored provenance JSON directly without deserializing and re-encoding it
        let stored: StoredProvenanceRaw<'_> = serde_json::from_str(line.trim_end())?;
        if !first {
            output.write_all(b",")?;
        }
        first = false;
        output.write_all(stored.provenance.get().as_bytes())?;
    }
    Ok(())
}

pub(super) fn file_matches_bytes(path: &Path, expected: &[u8]) -> io::Result<bool> {
    let mut file = File::open(path)?;
    if file.metadata()?.len() != u64::try_from(expected.len()).map_err(io::Error::other)? {
        return Ok(false);
    }
    let mut buffer = [0_u8; 16 * 1024];
    let mut offset = 0_usize;
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            return Ok(offset == expected.len());
        }
        let Some(actual) = buffer.get(..count) else {
            return Ok(false);
        };
        let Some(end) = offset.checked_add(count) else {
            return Ok(false);
        };
        if expected.get(offset..end) != Some(actual) {
            return Ok(false);
        }
        offset = end;
    }
}

pub(super) fn read_chunk_or_eof(reader: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0_usize;
    while filled < buffer.len() {
        let Some(slice) = buffer.get_mut(filled..) else {
            break;
        };
        match reader.read(slice) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

pub(super) fn file_matches_open(source: &mut File, stored_path: &Path) -> io::Result<bool> {
    let mut stored = File::open(stored_path)?;
    if source.metadata()?.len() != stored.metadata()?.len() {
        return Ok(false);
    }
    source.seek(SeekFrom::Start(0))?;
    let comparison = (|| {
        let mut source_buffer = [0_u8; 16 * 1024];
        let mut stored_buffer = [0_u8; 16 * 1024];
        loop {
            let source_count = read_chunk_or_eof(source, &mut source_buffer)?;
            let stored_count = read_chunk_or_eof(&mut stored, &mut stored_buffer)?;
            if source_count != stored_count {
                return Ok(false);
            }
            if source_count == 0 {
                return Ok(true);
            }
            if source_buffer.get(..source_count) != stored_buffer.get(..stored_count) {
                return Ok(false);
            }
        }
    })();
    source.seek(SeekFrom::Start(0))?;
    comparison
}

pub(super) enum OpenFileCopyError {
    Source,
    Destination(io::Error),
}

pub(super) fn scan_open_file(
    source: &mut File,
    mut destination: Option<&mut File>,
) -> Result<(u64, String), OpenFileCopyError> {
    source
        .seek(SeekFrom::Start(0))
        .map_err(|_| OpenFileCopyError::Source)?;
    let mut hasher = Sha256::new();
    let mut length = 0_u64;
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let count = source
            .read(&mut buffer)
            .map_err(|_| OpenFileCopyError::Source)?;
        if count == 0 {
            break;
        }
        length = length
            .checked_add(u64::try_from(count).map_err(|_| OpenFileCopyError::Source)?)
            .ok_or(OpenFileCopyError::Source)?;
        let bytes = buffer.get(..count).ok_or(OpenFileCopyError::Source)?;
        hasher.update(bytes);
        if let Some(dest) = destination.as_deref_mut() {
            dest.write_all(bytes)
                .map_err(OpenFileCopyError::Destination)?;
        }
    }
    source
        .seek(SeekFrom::Start(0))
        .map_err(|_| OpenFileCopyError::Source)?;
    Ok((length, l2_core::hex::encode_hex(&hasher.finalize())))
}

pub(super) fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(super) fn validate_flat_file_name(file_name: &str) -> io::Result<()> {
    if !crate::safe_filename::is_safe_flat_file_name(file_name) {
        return Err(invalid("artifact file name must be a safe flat name"));
    }
    Ok(())
}

pub(super) fn bump(counter: &mut u64, increment: u64) -> io::Result<()> {
    *counter = counter
        .checked_add(increment)
        .ok_or_else(|| invalid("artifact export counter overflow"))?;
    Ok(())
}

pub(super) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

impl ArtifactCollection {
    pub(super) fn find_duplicate(
        &self,
        bucket: &Path,
        mut matches_file: impl FnMut(&Path) -> io::Result<bool>,
    ) -> io::Result<Option<IndexedArtifact>> {
        let entries = match fs::read_dir(bucket) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        for entry in entries {
            let entry = entry?;
            if !entry
                .file_name()
                .to_string_lossy()
                .ends_with(".record.json")
            {
                continue;
            }
            let record = serde_json::from_slice::<IndexedArtifact>(&fs::read(entry.path())?)?;
            if matches_file(&self.staging.join(&record.file_name))? {
                return Ok(Some(record));
            }
        }
        Ok(None)
    }

    pub(super) fn bucket_path(&self, byte_length: u64, digest: &str) -> PathBuf {
        self.index.join(format!("{byte_length:020}-{digest}"))
    }

    pub(super) fn record_path(bucket: &Path, entry_id: u64) -> PathBuf {
        bucket.join(record_file_name(entry_id))
    }

    pub(super) fn provenance_path(&self, record: &IndexedArtifact) -> PathBuf {
        self.index
            .join(&record.bucket_name)
            .join(provenance_file_name(record.entry_id))
    }

    pub(super) fn origin_directory(bucket: &Path, entry_id: u64) -> PathBuf {
        bucket.join(format!("entry-{entry_id:020}.origins"))
    }

    pub(super) fn origin_index_path(origin_directory: &Path, canonical_origin: &[u8]) -> PathBuf {
        let digest = Sha256::digest(canonical_origin);
        origin_directory.join(l2_core::hex::encode_hex(&digest))
    }

    pub(super) fn unique_file_name(&self, suggested: &str) -> io::Result<String> {
        validate_flat_file_name(suggested)?;
        if !self.staging.join(suggested).exists() {
            return Ok(suggested.to_owned());
        }
        let (stem, extension) = suggested
            .rsplit_once('.')
            .filter(|(stem, _)| !stem.is_empty())
            .unwrap_or((suggested, ""));
        let mut suffix = 2_u64;
        loop {
            let candidate = if extension.is_empty() {
                format!("{stem}-{suffix}")
            } else {
                format!("{stem}-{suffix}.{extension}")
            };
            if !self.staging.join(&candidate).exists() {
                return Ok(candidate);
            }
            suffix = suffix.checked_add(1).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "artifact name count overflow")
            })?;
        }
    }
}
