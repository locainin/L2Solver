//! Bounded, lossless storage for automatic recovery reports
//! The physical encoding is private to the recovery graph and its checkpoints

mod reader;

use super::super::{Case, EvidenceError, GraphRead, Node};
use super::{blob_index::BlobIndex, scratch::Scratch, view::View};
use crate::evidence::case::payloads::{
    DESCRIPTOR, Descriptor, EXTERNAL, HEADER, MAGIC, MIN_SPILL, describe,
};
use crate::{evidence::graph::CHUNK, job::MemoryClass};
use flate2::{Compress, Compression, FlushCompress, Status};
use serde::{
    Serialize,
    ser::{Error as _, SerializeSeq},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fmt,
    io::{self, Read},
};

/// Reusable off-Case compressor for pre-packing export receipts on worker threads
#[derive(Debug)]
pub struct ReceiptPacker {
    scratch: CompressScratch,
}

impl Default for ReceiptPacker {
    fn default() -> Self {
        Self::new()
    }
}

impl ReceiptPacker {
    /// Create a reusable receipt compressor with no upfront heap allocation
    #[must_use]
    pub const fn new() -> Self {
        Self {
            scratch: CompressScratch::new(),
        }
    }

    /// Compute only the content digest when the target Case keeps receipts uncompressed
    #[must_use]
    pub fn prehash_plain(bytes: &[u8]) -> PrepackedReceipt {
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        PrepackedReceipt {
            original_id: format!("sha256:{}", l2_core::hex::encode_hex(&digest)),
            packed: None,
            plain_only: true,
        }
    }

    /// Hash and compress a receipt payload ahead of committing it to a `Case`
    ///
    /// # Errors
    /// Returns an error if compression or scratch allocation fails
    pub fn prepack(
        &mut self,
        kind: &str,
        bytes: &[u8],
    ) -> Result<Option<PrepackedReceipt>, EvidenceError> {
        if !(MIN_BYTES..=receipt_limit(kind)).contains(&bytes.len()) {
            return Ok(None);
        }
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        let original_id = format!("sha256:{}", l2_core::hex::encode_hex(&digest));
        let packed = self.scratch.pack(bytes, &digest)?.map(|package| {
            let package_digest: [u8; 32] = Sha256::digest(&package).into();
            (package, package_digest)
        });
        Ok(Some(PrepackedReceipt {
            original_id,
            packed,
            plain_only: false,
        }))
    }
}

/// Detached hash and optional compressed package ready for `Case::add_prepacked_export_receipt_node`
#[derive(Debug)]
pub struct PrepackedReceipt {
    original_id: String,
    packed: Option<(Vec<u8>, [u8; 32])>,
    plain_only: bool,
}

/// Reusable deflate/inflate states and scratch buffer to avoid repeated large allocations
pub(in crate::evidence) struct CompressScratch {
    encoder: Option<Compress>,
    decoder: Option<flate2::Decompress>,
    buffer: Vec<u8>,
}

impl fmt::Debug for CompressScratch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CompressScratch")
            .field("buffer_capacity", &self.buffer.capacity())
            .finish_non_exhaustive()
    }
}

impl CompressScratch {
    const fn new() -> Self {
        Self {
            encoder: None,
            decoder: None,
            buffer: Vec::new(),
        }
    }

    fn decoder(&mut self) -> &mut flate2::Decompress {
        self.decoder.get_or_insert_with(|| flate2::Decompress::new(true))
    }

    // Compress into the reusable buffer in bounded increments so highly compressible
    // receipts never touch or zero-fill a multi-megabyte buffer
    fn pack(&mut self, bytes: &[u8], digest: &[u8; 32]) -> Result<Option<Vec<u8>>, EvidenceError> {
        let encoder = self
            .encoder
            .get_or_insert_with(|| Compress::new(Compression::fast(), true));
        encoder.reset();
        let initial = bytes.len().clamp(HEADER + 256, 32 * 1024);
        if self.buffer.capacity() < initial {
            self.buffer
                .try_reserve(initial - self.buffer.len())
                .map_err(|_| EvidenceError::AllocationFailed {
                    field: "packed receipt",
                })?;
        }
        self.buffer.clear();
        self.buffer.extend_from_slice(MAGIC);
        self.buffer.extend_from_slice(
            &u32::try_from(bytes.len())
                .map_err(|_| EvidenceError::WriteFailed)?
                .to_le_bytes(),
        );
        self.buffer.extend_from_slice(digest);
        let max_out = bytes.len().saturating_sub(HEADER);
        let mut in_pos = 0usize;
        let mut out_pos = HEADER;
        loop {
            let target_len = (out_pos + 32 * 1024).min(bytes.len());
            if target_len > self.buffer.len() {
                self.buffer
                    .try_reserve(target_len - self.buffer.len())
                    .map_err(|_| EvidenceError::AllocationFailed {
                        field: "packed receipt",
                    })?;
                self.buffer.resize(target_len, 0);
            }
            let before_in = encoder.total_in();
            let before_out = encoder.total_out();
            let input = bytes.get(in_pos..).ok_or(EvidenceError::WriteFailed)?;
            let output = self
                .buffer
                .get_mut(out_pos..target_len)
                .ok_or(EvidenceError::WriteFailed)?;
            let status = encoder
                .compress(input, output, FlushCompress::Finish)
                .map_err(|_| EvidenceError::WriteFailed)?;
            in_pos += usize::try_from(encoder.total_in() - before_in)
                .map_err(|_| EvidenceError::WriteFailed)?;
            out_pos += usize::try_from(encoder.total_out() - before_out)
                .map_err(|_| EvidenceError::WriteFailed)?;
            if status == Status::StreamEnd {
                if encoder.total_out() >= max_out as u64 {
                    return Ok(None);
                }
                if encoder.total_in() != bytes.len() as u64 {
                    return Err(EvidenceError::WriteFailed);
                }
                let mut result = Vec::new();
                result.try_reserve_exact(out_pos).map_err(|_| {
                    EvidenceError::AllocationFailed {
                        field: "packed receipt",
                    }
                })?;
                result.extend_from_slice(
                    self.buffer.get(..out_pos).ok_or(EvidenceError::WriteFailed)?,
                );
                return Ok(Some(result));
            }
            if out_pos >= bytes.len() {
                // Incompressible receipt would not save space over the plain payload
                return Ok(None);
            }
        }
    }
}

/// Reusable inflate state and decoded output buffer for publication passes
pub(super) struct DecodeScratch {
    zlib: flate2::Decompress,
    buffer: Vec<u8>,
}

impl DecodeScratch {
    pub(super) fn new() -> Self {
        Self {
            zlib: flate2::Decompress::new(true),
            buffer: Vec::new(),
        }
    }

    pub(super) fn decode_into(
        &mut self,
        receipt: &Receipt,
        stored: &[u8],
        verify_sha: bool,
        validate_json: bool,
    ) -> io::Result<&[u8]> {
        let compressed = stored.get(HEADER..).ok_or_else(invalid)?;
        self.zlib.reset(true);
        // Only grow the reusable decode buffer; avoid zero-filling already-initialized bytes
        if self.buffer.len() < receipt.length {
            self.buffer
                .try_reserve(receipt.length - self.buffer.len())
                .map_err(io::Error::other)?;
            self.buffer.resize(receipt.length, 0);
        }
        let mut in_pos = 0usize;
        let mut out_pos = 0usize;
        loop {
            let before_in = self.zlib.total_in();
            let before_out = self.zlib.total_out();
            let input = compressed.get(in_pos..).ok_or_else(invalid)?;
            let output = self
                .buffer
                .get_mut(out_pos..receipt.length)
                .ok_or_else(invalid)?;
            let status = self
                .zlib
                .decompress(input, output, flate2::FlushDecompress::None)
                .map_err(|_| invalid())?;
            let consumed =
                usize::try_from(self.zlib.total_in() - before_in).map_err(io::Error::other)?;
            let produced =
                usize::try_from(self.zlib.total_out() - before_out).map_err(io::Error::other)?;
            in_pos += consumed;
            out_pos += produced;
            if status == Status::StreamEnd {
                if in_pos != compressed.len() || out_pos != receipt.length {
                    return Err(invalid());
                }
                break;
            }
            if out_pos == receipt.length {
                // Trailer may still follow an exactly full output buffer
                let mut extra = [0u8; 1];
                let before_trailer_in = self.zlib.total_in();
                let before_trailer_out = self.zlib.total_out();
                let input = compressed.get(in_pos..).ok_or_else(invalid)?;
                let trailer_status = self
                    .zlib
                    .decompress(input, &mut extra, flate2::FlushDecompress::None)
                    .map_err(|_| invalid())?;
                in_pos += usize::try_from(self.zlib.total_in() - before_trailer_in)
                    .map_err(io::Error::other)?;
                let extra_out = self.zlib.total_out() - before_trailer_out;
                if trailer_status != Status::StreamEnd
                    || extra_out != 0
                    || in_pos != compressed.len()
                {
                    return Err(invalid());
                }
                break;
            }
            if consumed == 0 && produced == 0 {
                return Err(invalid());
            }
        }
        let decoded = self.buffer.get(..receipt.length).ok_or_else(invalid)?;
        if verify_sha {
            let digest = Sha256::digest(decoded);
            if receipt.id.strip_prefix("sha256:")
                != Some(l2_core::hex::encode_hex(&digest).as_str())
            {
                return Err(invalid());
            }
        }
        if validate_json {
            super::arena_json::validate_json(decoded)?;
        }
        Ok(decoded)
    }
}

// JSON cannot begin with NUL. Only the report kinds below opt into this
// encoding, so a captured file can contain these exact bytes without changing it
const MIN_BYTES: usize = 4096;
const MAX_BYTES: usize = 4 * 1024 * 1024;
const CODEC_BYTES: u64 = 512 * 1024;
// Keep automatic receipts uncompressed in memory (avoiding deflate + double-inflate
// + triple-SHA-256) when a generous live-memory budget (>= 512 MiB) is active,
// capped at min(budget / 32, 128 MiB) per Case so memory stays strictly bounded
const PLAIN_RECEIPT_MIN_BUDGET: u64 = 512 << 20;
const MAX_PLAIN_RECEIPT_BYTES: usize = 128 << 20;

fn receipt_limit(kind: &str) -> usize {
    match kind {
        "recovery_framing_discovery_report" | "recovery_record_discovery_report" => {
            crate::protocol::MAX_PROTOCOL_REPORT_BYTES
        }
        "record_parse_receipt"
        | "recovery_transform_proposal_report"
        | "framing_transform_page" => MAX_BYTES,
        _ => 0,
    }
}

pub(super) fn eligible(kind: &str) -> bool {
    receipt_limit(kind) != 0
}

impl Case {
    /// Whether this Case currently stores automatic receipts uncompressed in memory
    #[must_use]
    pub fn prefers_plain_receipt(&self, bytes_len: usize) -> bool {
        if self.packed_any_receipt || self.blob_byte_limit().is_some() {
            return false;
        }
        let Some(limit) = self.memory_limit_bytes() else {
            return false;
        };
        if limit < PLAIN_RECEIPT_MIN_BUDGET {
            return false;
        }
        let cap = usize::try_from(limit / 32)
            .unwrap_or(MAX_PLAIN_RECEIPT_BYTES)
            .min(MAX_PLAIN_RECEIPT_BYTES);
        self.blob_bytes
            .checked_add(bytes_len)
            .is_some_and(|total| total <= cap)
    }

    /// Retain a generated export report whose original JSON is restored at publication
    ///
    /// Intermediate Case blobs can contain a compressed package or a content-addressed
    /// descriptor for a package kept in a private file by the paged storage policy
    /// Keep user content in ordinary byte nodes. Live analyzers can use [`Self::read_export_receipt`]
    ///
    /// # Errors
    /// Returns an error if compression, admission or the evidence write fails
    pub fn add_export_receipt_node(
        &mut self,
        kind: &str,
        bytes: &[u8],
        details: Value,
    ) -> Result<u64, EvidenceError> {
        // Caller-selected blob limits continue to apply to the original bytes
        if self.blob_byte_limit().is_some()
            || !(MIN_BYTES..=receipt_limit(kind)).contains(&bytes.len())
        {
            return self.add_bytes_node(kind, bytes, Vec::new(), details);
        }
        // Reuse existing plain bytes even when another node owns the original
        // JSON. A second physical blob would alias it in the published index
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        let original = format!("sha256:{}", l2_core::hex::encode_hex(&digest));
        if self.blob(&original).is_some() || self.prefers_plain_receipt(bytes.len()) {
            return self.add_bytes_node_with_digest(kind, bytes, original, Vec::new(), details);
        }
        self.packed_any_receipt = true;
        let _charge = self
            .memory_budget()
            .map(|budget| {
                budget.try_reserve(MemoryClass::Executor, CODEC_BYTES + bytes.len() as u64)
            })
            .transpose()
            .map_err(EvidenceError::Memory)?;
        let packed = {
            let slot = self
                .receipt_scratch
                .get_mut()
                .map_err(|_| EvidenceError::WriteFailed)?;
            let scratch = slot.get_or_insert_with(|| Box::new(CompressScratch::new()));
            scratch.pack(bytes, &digest)?
        };
        let Some(stored) = packed else {
            return self.add_bytes_node_with_digest(kind, bytes, original, Vec::new(), details);
        };
        let package_digest: [u8; 32] = Sha256::digest(&stored).into();
        self.retain_package(kind, bytes, original, &stored, package_digest, details)
    }

    /// Retain a receipt whose digest and compressed package were precomputed off-thread
    ///
    /// Performs the exact same blob-limit, deduplication, and memory-admission checks as
    /// [`Self::add_export_receipt_node`]
    ///
    /// # Errors
    /// Returns an error if admission or the evidence write fails
    pub fn add_prepacked_export_receipt_node(
        &mut self,
        kind: &str,
        bytes: &[u8],
        prepacked: Option<PrepackedReceipt>,
        details: Value,
    ) -> Result<u64, EvidenceError> {
        let Some(prepacked) = prepacked else {
            return self.add_export_receipt_node(kind, bytes, details);
        };
        if self.blob_byte_limit().is_some()
            || !(MIN_BYTES..=receipt_limit(kind)).contains(&bytes.len())
        {
            return self.add_bytes_node(kind, bytes, Vec::new(), details);
        }
        if self.blob(&prepacked.original_id).is_some() || self.prefers_plain_receipt(bytes.len()) {
            return self.add_bytes_node_with_digest(
                kind,
                bytes,
                prepacked.original_id,
                Vec::new(),
                details,
            );
        }
        if prepacked.plain_only {
            return self.add_export_receipt_node(kind, bytes, details);
        }
        self.packed_any_receipt = true;
        let _charge = self
            .memory_budget()
            .map(|budget| {
                budget.try_reserve(MemoryClass::Executor, CODEC_BYTES + bytes.len() as u64)
            })
            .transpose()
            .map_err(EvidenceError::Memory)?;
        let Some((package, package_digest)) = prepacked.packed else {
            return self.add_bytes_node_with_digest(
                kind,
                bytes,
                prepacked.original_id,
                Vec::new(),
                details,
            );
        };
        self.retain_package(
            kind,
            bytes,
            prepacked.original_id,
            &package,
            package_digest,
            details,
        )
    }

    fn retain_package(
        &mut self,
        kind: &str,
        bytes: &[u8],
        original_id: String,
        package: &[u8],
        digest: [u8; 32],
        details: Value,
    ) -> Result<u64, EvidenceError> {
        let descriptor = (self.is_paged() && package.len() >= MIN_SPILL)
            .then(|| describe(package, &digest))
            .transpose()?;
        let descriptor_id = descriptor
            .as_deref()
            .map(|stored| format!("sha256:{}", crate::sha256(stored)));
        if let (Some(stored), Some(id)) = (descriptor.as_deref(), descriptor_id.as_ref())
            && let Some(index) = self.blob_position(id)
        {
            // Captured files can contain a literal descriptor. Only reuse
            // packages that were actually staged as typed reports
            if !self.payloads.contains(index) {
                return self.add_bytes_node_with_digest(
                    kind,
                    bytes,
                    original_id,
                    Vec::new(),
                    details,
                );
            }
            let mut remaining = package;
            self.stream_package(index, |chunk| {
                remaining = remaining
                    .strip_prefix(chunk)
                    .ok_or(EvidenceError::HashCollision)?;
                Ok(())
            })?;
            if !remaining.is_empty() {
                return Err(EvidenceError::HashCollision);
            }
            return self.add_bytes_node_with_digest(
                kind,
                stored,
                id.clone(),
                Vec::new(),
                details,
            );
        }
        // A pre-existing Case can enable paging after a resident report has
        // already committed. Keep a single entry in the logical blob index
        let package_id = format!("sha256:{}", l2_core::hex::encode_hex(&digest));
        if self.blob(&package_id).is_some() {
            let resident = self.nodes().iter().rev().any(|node| {
                eligible(&node.kind) && node.blob.as_deref() == Some(package_id.as_str())
            });
            return if resident {
                self.add_bytes_node_with_digest(kind, package, package_id, Vec::new(), details)
            } else {
                self.add_bytes_node_with_digest(kind, bytes, original_id, Vec::new(), details)
            };
        }
        let index = self.blobs().len();
        let staged = descriptor
            .as_ref()
            .map(|_| self.stage_package(package))
            .transpose()?;
        let (stored, stored_id) = match (descriptor.as_deref(), descriptor_id) {
            (Some(desc), Some(id)) => (desc, id),
            _ => (package, package_id),
        };
        let node = self.add_bytes_node_with_digest(kind, stored, stored_id, Vec::new(), details)?;
        if let Some(end) = staged {
            self.commit_package(index, end);
        }
        self.receipt_savings = self
            .receipt_savings
            .saturating_add(bytes.len() - stored.len());
        Ok(node)
    }

    /// Temporary decoder space required to publish this resident node
    ///
    /// Plain blobs and nodes without a typed report need no decoder allocation
    ///
    /// # Errors
    /// Missing blobs and invalid package headers fail the estimate
    pub fn export_receipt_scratch_bytes(&self, node: &Node) -> Result<u64, EvidenceError> {
        if !eligible(&node.kind) || node.blob.is_none() {
            return Ok(0);
        }
        let (bytes, receipt) = self.receipt_payload(node)?;
        let package = if bytes.starts_with(EXTERNAL) {
            Descriptor::parse(bytes)?.length as u64
        } else {
            0
        };
        Ok(receipt.as_ref().map_or(0, Receipt::scratch_bytes) + package)
    }

    fn receipt_payload(&self, node: &Node) -> Result<(&[u8], Option<Receipt>), EvidenceError> {
        let bytes = &node
            .blob
            .as_deref()
            .and_then(|blob| self.blob(blob))
            .ok_or(EvidenceError::MissingReference {
                kind: "report blob",
            })?
            .bytes;
        let receipt = Receipt::from_header(bytes, bytes.len(), &node.kind)
            .map_err(|_| EvidenceError::InvalidJson)?;
        Ok((bytes, receipt))
    }

    /// Deserialize a live report from its original JSON or an authenticated package
    ///
    /// Reads charge the codec, a decoded window and one external input window when needed.
    /// Callers should select only the fields needed for the current operation
    ///
    /// # Errors
    /// Missing reports, invalid packages or JSON and insufficient memory fail the read
    pub fn read_export_receipt<T: serde::de::DeserializeOwned>(
        &self,
        id: u64,
    ) -> Result<T, EvidenceError> {
        let node = self
            .node(id)
            .filter(|node| eligible(&node.kind))
            .ok_or(EvidenceError::MissingReference { kind: "report" })?;
        let (bytes, receipt) = self.receipt_payload(node)?;
        let Some(receipt) = receipt else {
            return serde_json::from_slice(bytes).map_err(|_| EvidenceError::InvalidJson);
        };
        let _charge = self
            .memory_budget()
            .map(|budget| {
                budget.try_reserve(MemoryClass::Executor, CODEC_BYTES + reader::WINDOW as u64)
            })
            .transpose()
            .map_err(EvidenceError::Memory)?;
        if bytes.starts_with(EXTERNAL) {
            let descriptor = Descriptor::parse(bytes)?;
            let index = node
                .blob
                .as_deref()
                .and_then(|id| self.blob_position(id))
                .ok_or(EvidenceError::ReceiptStorage)?;
            let _window = self
                .memory_budget()
                .map(|budget| budget.try_reserve(MemoryClass::Executor, CHUNK as u64))
                .transpose()
                .map_err(EvidenceError::Memory)?;
            let mut stored =
                io::BufReader::with_capacity(CHUNK, self.payloads.reader(index, &descriptor)?);
            let mut header = [0; HEADER];
            stored
                .read_exact(&mut header)
                .map_err(|_| EvidenceError::ReceiptStorage)?;
            descriptor.check_header(&header)?;
            if let Ok(mut guard) = self.receipt_scratch.try_lock() {
                let scratch = guard.get_or_insert_with(|| Box::new(CompressScratch::new()));
                return parse_stream(receipt.stream_with(stored, scratch.decoder()));
            }
            return parse_stream(receipt.stream(stored));
        }
        if let Ok(mut guard) = self.receipt_scratch.try_lock() {
            let scratch = guard.get_or_insert_with(|| Box::new(CompressScratch::new()));
            return parse_stream(
                receipt
                    .reader_with(bytes, scratch.decoder())
                    .map_err(|_| EvidenceError::InvalidJson)?,
            );
        }
        parse_stream(
            receipt
                .reader(bytes)
                .map_err(|_| EvidenceError::InvalidJson)?,
        )
    }

    /// Original blob bytes to charge against a frozen analysis work plan
    ///
    /// Memory and storage admission still use the retained physical size.
    /// Saturation makes the next checked addition of index metadata fail closed
    #[must_use]
    pub const fn analysis_blob_bytes(&self) -> usize {
        self.blob_bytes.saturating_add(self.receipt_savings)
    }

    // Rebuild once after loading the indexed graph, without trusting a cached
    // total from a checkpoint. Multiple reports can share a single payload
    pub(in crate::evidence) fn restore_receipt_savings(&mut self) -> Result<(), EvidenceError> {
        let mut seen = Vec::new();
        let mut charge = None;
        let mut savings = 0usize;
        let mut external = 0;
        for node in self.nodes().iter().filter(|node| eligible(&node.kind)) {
            let Some(id) = node.blob.as_deref() else {
                continue;
            };
            let position = self.blob_position(id).ok_or(EvidenceError::InvalidJson)?;
            let blob = self
                .blobs()
                .get(position)
                .ok_or(EvidenceError::InvalidJson)?;
            if blob.bytes.first() != Some(&0) {
                continue;
            }
            if seen.is_empty() {
                let count = self.blobs().len();
                charge = self
                    .memory_budget()
                    .map(|budget| budget.try_reserve(MemoryClass::Executor, count as u64))
                    .transpose()
                    .map_err(EvidenceError::Memory)?;
                seen.try_reserve_exact(count)
                    .map_err(|_| EvidenceError::AllocationFailed {
                        field: "packed receipt index",
                    })?;
                seen.resize(count, false);
            }
            // A shared package must satisfy the bound of every referring kind
            let receipt = Receipt::from_header(&blob.bytes, blob.bytes.len(), &node.kind)
                .map_err(|_| EvidenceError::InvalidJson)?
                .ok_or(EvidenceError::InvalidJson)?;
            let counted = seen.get_mut(position).ok_or(EvidenceError::InvalidJson)?;
            if !*counted {
                if blob.bytes.starts_with(EXTERNAL) {
                    if !self.payloads.contains(position) {
                        return Err(EvidenceError::ReceiptStorage);
                    }
                    external += 1;
                }
                savings = savings.saturating_add(receipt.length - blob.bytes.len());
                *counted = true;
            }
        }
        if external != self.payloads.indices().len() {
            return Err(EvidenceError::ReceiptStorage);
        }
        self.receipt_savings = savings;
        if savings > 0 {
            self.packed_any_receipt = true;
        }
        drop(charge);
        Ok(())
    }
}

// Only accept JSON after the decoder authenticates the entire package and trailer
fn parse_stream<T: serde::de::DeserializeOwned>(reader: impl Read) -> Result<T, EvidenceError> {
    serde_json::from_reader(io::BufReader::with_capacity(reader::WINDOW, reader))
        .map_err(|_| EvidenceError::InvalidJson)
}

pub(super) fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid packed recovery receipt",
    )
}

#[derive(Clone)]
pub(super) struct Receipt {
    pub(super) id: String,
    pub(super) length: usize,
}

impl Receipt {
    fn from_header(header: &[u8], stored: usize, kind: &str) -> io::Result<Option<Self>> {
        if header.first() != Some(&0) {
            return Ok(None);
        }
        // A binary report with an unknown version cannot be legacy JSON
        let (rest, stored) = if let Some(rest) = header.strip_prefix(EXTERNAL) {
            if stored != DESCRIPTOR {
                return Err(invalid());
            }
            (
                rest,
                Descriptor::parse(header).map_err(|_| invalid())?.length,
            )
        } else {
            (header.strip_prefix(MAGIC).ok_or_else(invalid)?, stored)
        };
        let length = usize::try_from(u32::from_le_bytes(
            rest.first_chunk().copied().ok_or_else(invalid)?,
        ))
        .map_err(io::Error::other)?;
        let digest = rest.get(4..36).ok_or_else(invalid)?;
        if !(MIN_BYTES..=receipt_limit(kind)).contains(&length)
            || stored <= HEADER
            || stored >= length
        {
            return Err(invalid());
        }
        Ok(Some(Self {
            id: format!("sha256:{}", l2_core::hex::encode_hex(digest)),
            length,
        }))
    }

    pub(super) fn decode(&self, stored: &[u8]) -> io::Result<Vec<u8>> {
        let mut decoded = self.reader(stored)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(self.length)
            .map_err(io::Error::other)?;
        bytes.resize(self.length, 0);
        decoded.read_exact(&mut bytes)?;
        // The final checksum can follow an exactly full output buffer
        if decoded.read(&mut [0])? != 0 {
            return Err(invalid());
        }
        serde_json::from_slice::<serde::de::IgnoredAny>(&bytes).map_err(io::Error::other)?;
        Ok(bytes)
    }

    pub(super) const fn scratch_bytes(&self) -> u64 {
        self.length as u64 + CODEC_BYTES
    }
}

impl BlobIndex {
    pub(super) fn register(
        &mut self,
        node: &Node,
        view: View<'_>,
        scratch: &Scratch,
    ) -> io::Result<()> {
        if !eligible(&node.kind) {
            return Ok(());
        }
        let Some(id) = node.blob.as_deref() else {
            return Ok(());
        };
        if let Some(prior) = self.report(Some(id))? {
            if prior.length > receipt_limit(&node.kind) {
                return Err(invalid());
            }
            return Ok(());
        }
        let descriptor = match view {
            View::Memory(case) => {
                let bytes = &case.blob(id).ok_or_else(invalid)?.bytes;
                Receipt::from_header(bytes, bytes.len(), &node.kind)?
            }
            View::Disk(graph) => {
                let length = usize::try_from(graph.blob_length(id)?).map_err(io::Error::other)?;
                let header = graph.blob_range(id, 0, DESCRIPTOR.min(length))?;
                Receipt::from_header(&header, length, &node.kind)?
            }
        };
        if let Some(receipt) = descriptor {
            self.add_report(id, receipt, scratch)?;
        }
        Ok(())
    }

    pub(super) fn check_sources(&self, view: View<'_>) -> io::Result<()> {
        // No captured source may be redirected when the original report
        // digest replaces its private blob ID in the reference table
        for page in view.sources() {
            for source in page?.iter() {
                if self.report(source.blob.as_deref())?.is_some() {
                    return Err(invalid());
                }
            }
        }
        Ok(())
    }
}

pub(super) struct LogicalNodes<'a>(pub(super) View<'a>, pub(super) &'a BlobIndex);

impl Serialize for LogicalNodes<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut sequence = serializer.serialize_seq(None)?;
        for page in self.0.nodes() {
            for node in page.map_err(S::Error::custom)?.iter() {
                if let Some(report) = self
                    .1
                    .report(node.blob.as_deref())
                    .map_err(S::Error::custom)?
                {
                    if !eligible(&node.kind) || !node.ranges.is_empty() {
                        return Err(S::Error::custom(invalid()));
                    }
                    let mut original = node.clone();
                    original.blob = Some(report.into_owned().id);
                    sequence.serialize_element(&original)?;
                } else {
                    sequence.serialize_element(node)?;
                }
            }
        }
        sequence.end()
    }
}
