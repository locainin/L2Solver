//! Authenticated scratch storage for large, private report packages

use super::{Case, EvidenceError, memory};
use crate::{evidence::graph::CHUNK, job::MemoryClass};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    sync::Mutex,
};

#[cfg(all(test, target_pointer_width = "64"))]
#[path = "../../../tests/evidence/paged_receipts_internal.rs"]
mod tests;

pub(in crate::evidence) const MAGIC: &[u8] = b"\0L2R\x01";
pub(in crate::evidence) const HEADER: usize = MAGIC.len() + 4 + 32;
pub(in crate::evidence) const MIN_SPILL: usize = 64 * 1024;
pub(in crate::evidence) const EXTERNAL: &[u8] = b"\0L2R\x02";
pub(in crate::evidence) const DESCRIPTOR: usize = HEADER + 4 + 32;

// Only this deterministic commitment is retained in the Case blob vector.
// Never include a local filename, offset, or any other invocation-specific data
pub(in crate::evidence) fn describe(
    package: &[u8],
    digest: &[u8; 32],
) -> Result<Vec<u8>, EvidenceError> {
    let mut bytes = Vec::with_capacity(DESCRIPTOR);
    bytes.extend_from_slice(EXTERNAL);
    bytes.extend_from_slice(
        package
            .get(MAGIC.len()..HEADER)
            .ok_or(EvidenceError::InvalidJson)?,
    );
    bytes.extend_from_slice(
        &u32::try_from(package.len())
            .map_err(|_| EvidenceError::InvalidJson)?
            .to_le_bytes(),
    );
    bytes.extend_from_slice(digest);
    Ok(bytes)
}

pub(in crate::evidence) struct Descriptor<'a> {
    pub(in crate::evidence) length: usize,
    header: &'a [u8],
    digest: &'a [u8],
}

impl<'a> Descriptor<'a> {
    pub(in crate::evidence) fn parse(bytes: &'a [u8]) -> Result<Self, EvidenceError> {
        let invalid = EvidenceError::HashMismatch;
        if bytes.len() != DESCRIPTOR || !bytes.starts_with(EXTERNAL) {
            return Err(invalid);
        }
        let header = bytes
            .get(MAGIC.len()..HEADER)
            .ok_or_else(|| invalid.clone())?;
        let rest = bytes.get(HEADER..).ok_or_else(|| invalid.clone())?;
        let length = read_length(rest)?;
        let original = read_length(header)?;
        if !(MIN_SPILL..original).contains(&length)
            || original > crate::protocol::MAX_PROTOCOL_REPORT_BYTES
        {
            return Err(invalid);
        }
        Ok(Self {
            length,
            header,
            digest: rest.get(4..).ok_or(invalid)?,
        })
    }

    pub(in crate::evidence) fn check_header(&self, first: &[u8]) -> Result<(), EvidenceError> {
        if !first.starts_with(MAGIC) || first.get(MAGIC.len()..HEADER) != Some(self.header) {
            return Err(EvidenceError::HashMismatch);
        }
        Ok(())
    }

    pub(in crate::evidence) fn authenticate(
        &self,
        length: usize,
        digest: &[u8],
    ) -> Result<(), EvidenceError> {
        if length != self.length || digest != self.digest {
            return Err(EvidenceError::HashMismatch);
        }
        Ok(())
    }

    pub(in crate::evidence) fn buffer(&self) -> Result<Vec<u8>, EvidenceError> {
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(self.length)
            .map_err(|_| EvidenceError::AllocationFailed {
                field: "report payload",
            })?;
        Ok(bytes)
    }
}

fn read_length(bytes: &[u8]) -> Result<usize, EvidenceError> {
    let value = bytes
        .first_chunk()
        .copied()
        .ok_or(EvidenceError::HashMismatch)?;
    usize::try_from(u32::from_le_bytes(value)).map_err(|_| EvidenceError::HashMismatch)
}

#[derive(Default, Debug)]
pub(in crate::evidence) struct Payloads {
    // Sparse by zero-based blob index. The preceding end is the next start
    pub(super) rows: Vec<(usize, usize)>,
    file: Option<Mutex<File>>,
}

impl Payloads {
    pub(super) const fn bytes(&self) -> usize {
        match self.rows.as_slice().last() {
            Some(&(_, end)) => end,
            None => 0,
        }
    }

    pub(in crate::evidence) fn indices(&self) -> impl ExactSizeIterator<Item = usize> + '_ {
        self.rows.iter().map(|&(index, _)| index)
    }

    pub(super) fn truncate(&mut self, count: usize) {
        let keep = self.rows.partition_point(|&(index, _)| index < count);
        self.rows.truncate(keep);
        // A failed append may have written a partial suffix. Only the committed
        // high-water mark is readable, and the next append overwrites the suffix
        if keep == 0 {
            self.file = None;
        }
    }

    pub(in crate::evidence) fn contains(&self, index: usize) -> bool {
        self.rows.binary_search_by_key(&index, |row| row.0).is_ok()
    }

    // Keep the last committed end unchanged until all chunks have been checked
    fn append(
        &mut self,
        length: usize,
        write: impl FnOnce(&mut File) -> Result<(), EvidenceError>,
    ) -> Result<usize, EvidenceError> {
        let offset = self.bytes();
        let end = offset
            .checked_add(length)
            .ok_or(EvidenceError::ReceiptStorage)?;
        if self.file.is_none() {
            self.file = Some(Mutex::new(
                tempfile::tempfile().map_err(|_| EvidenceError::ReceiptStorage)?,
            ));
        }
        let file = self
            .file
            .as_mut()
            .and_then(|f| f.get_mut().ok())
            .ok_or(EvidenceError::ReceiptStorage)?;
        file.seek(SeekFrom::Start(offset as u64))
            .map_err(|_| EvidenceError::ReceiptStorage)?;
        write(file)?;
        Ok(end)
    }

    pub(in crate::evidence) fn reader<'a>(
        &'a self,
        index: usize,
        descriptor: &'a Descriptor<'a>,
    ) -> Result<impl Read + 'a, EvidenceError> {
        let slot = self
            .rows
            .binary_search_by_key(&index, |row| row.0)
            .map_err(|_| EvidenceError::ReceiptStorage)?;
        let start = self
            .rows
            .get(..slot)
            .and_then(|rows| rows.last())
            .map_or(0, |row| row.1);
        let end = self.rows.get(slot).ok_or(EvidenceError::ReceiptStorage)?.1;
        if end.checked_sub(start) != Some(descriptor.length) {
            return Err(EvidenceError::HashMismatch);
        }
        let file = self.file.as_ref().ok_or(EvidenceError::ReceiptStorage)?;
        Ok(PackageReader {
            file,
            start,
            descriptor,
            position: 0,
            hash: Sha256::new(),
            header: [0; HEADER],
        })
    }

    pub(in crate::evidence) fn read(
        &self,
        index: usize,
        descriptor: &Descriptor<'_>,
    ) -> Result<Vec<u8>, EvidenceError> {
        let mut input = self.reader(index, descriptor)?;
        let mut bytes = descriptor.buffer()?;
        bytes.resize(descriptor.length, 0);
        input
            .read_exact(&mut bytes)
            .map_err(|_| EvidenceError::ReceiptStorage)?;
        Ok(bytes)
    }
}

struct PackageReader<'a> {
    file: &'a Mutex<File>,
    start: usize,
    descriptor: &'a Descriptor<'a>,
    position: usize,
    hash: Sha256,
    header: [u8; HEADER],
}

impl Read for PackageReader<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let length = output.len().min(self.descriptor.length - self.position);
        if length == 0 {
            return Ok(0);
        }
        let data = output
            .get_mut(..length)
            .ok_or_else(|| io::Error::other("invalid range"))?;
        // Interleaved reads keep separate cursors. No consumer runs under the lock
        let mut file = self
            .file
            .lock()
            .map_err(|_| io::Error::other(EvidenceError::ReceiptStorage))?;
        file.seek(SeekFrom::Start((self.start + self.position) as u64))?;
        file.read_exact(data)?;
        drop(file);
        if let Some(header) = self.header.get_mut(self.position..) {
            for (slot, &byte) in header.iter_mut().zip(data.iter()) {
                *slot = byte;
            }
        }
        self.hash.update(&*data);
        self.position += length;
        // The last read always authenticates, even for callers using read_exact
        if self.position == self.descriptor.length {
            self.descriptor
                .check_header(&self.header)
                .map_err(io::Error::other)?;
            let digest = std::mem::take(&mut self.hash).finalize();
            self.descriptor
                .authenticate(self.position, &digest)
                .map_err(io::Error::other)?;
        }
        Ok(length)
    }
}

impl Case {
    // The sink is private staging. Never commit its rows until the final digest matches
    pub(in crate::evidence) fn stream_package(
        &self,
        index: usize,
        mut accept: impl FnMut(&[u8]) -> Result<(), EvidenceError>,
    ) -> Result<usize, EvidenceError> {
        let blob = self.blobs.get(index).ok_or(EvidenceError::ReceiptStorage)?;
        let descriptor = Descriptor::parse(&blob.bytes)?;
        let mut reader = self.payloads.reader(index, &descriptor)?;
        let _charge = self
            .memory_budget()
            .map(|b| b.try_reserve(MemoryClass::Executor, CHUNK as u64))
            .transpose()
            .map_err(EvidenceError::Memory)?;
        let mut buffer = Vec::new();
        buffer
            .try_reserve_exact(CHUNK)
            .map_err(|_| EvidenceError::AllocationFailed {
                field: "report chunk",
            })?;
        buffer.resize(CHUNK, 0);
        loop {
            let n = reader
                .read(&mut buffer)
                .map_err(|_| EvidenceError::ReceiptStorage)?;
            if n == 0 {
                break;
            }
            accept(buffer.get(..n).ok_or(EvidenceError::ReceiptStorage)?)?;
        }
        Ok(descriptor.length)
    }

    // Reserve the index before touching the file. No fallible operation is
    // needed to make a staged payload visible after its blob has committed
    pub(in crate::evidence) fn stage_package(
        &mut self,
        package: &[u8],
    ) -> Result<usize, EvidenceError> {
        self.stage_package_from(package.len(), |writer| writer.write_all(package))
    }

    pub(in crate::evidence) fn stage_package_from(
        &mut self,
        length: usize,
        write: impl FnOnce(&mut File) -> io::Result<()>,
    ) -> Result<usize, EvidenceError> {
        memory::grow_vec(&mut self.memory, &mut self.payloads.rows)?;
        self.payloads
            .rows
            .try_reserve(1)
            .map_err(|_| EvidenceError::AllocationFailed {
                field: "report payload index",
            })?;
        self.payloads.append(length, |out| {
            write(out).map_err(|_| EvidenceError::ReceiptStorage)
        })
    }

    pub(in crate::evidence) fn commit_package(&mut self, index: usize, end: usize) {
        self.payloads.rows.push((index, end));
    }

    pub(super) fn verify_payloads(&self) -> Result<(), EvidenceError> {
        for index in self.payloads.indices() {
            self.stream_package(index, |_| Ok(()))?;
        }
        Ok(())
    }

    pub(super) fn copy_payloads(&self) -> Result<Payloads, EvidenceError> {
        let mut copy = Payloads::default();
        copy.rows
            .try_reserve_exact(self.payloads.rows.len())
            .map_err(|_| EvidenceError::AllocationFailed {
                field: "report payload index",
            })?;
        for index in self.payloads.indices() {
            let blob = self.blobs.get(index).ok_or(EvidenceError::ReceiptStorage)?;
            let length = Descriptor::parse(&blob.bytes)?.length;
            let end = copy.append(length, |out| {
                self.stream_package(index, |chunk| {
                    out.write_all(chunk)
                        .map_err(|_| EvidenceError::ReceiptStorage)
                })
                .map(|_| ())
            })?;
            copy.rows.push((index, end));
        }
        Ok(copy)
    }
}
