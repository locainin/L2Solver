//! Stream atomic Case members into a private, seekable capture export

#[cfg(test)]
#[path = "../../tests/export/evidence/streaming.rs"]
mod tests;

use flate2::{Compression, write::GzEncoder};
use l2_workbench::evidence::{
    Case, DiskGraph, PUBLISHED_EVIDENCE_ENCODING_VERSION, write_published_case,
    write_published_case_single_threaded,
};
use l2_workbench::job::{MemoryBudget, MemoryClass};
use serde::Serialize;
use serde_json::Value;
use std::{
    error::Error,
    fs::File,
    io::{self, BufWriter, Seek, SeekFrom, Write},
    path::Path,
};

pub(super) const SIDECAR_FILE_NAME: &str = "evidence.jsonl.gz";
pub(super) const ENCODING_VERSION: u32 = PUBLISHED_EVIDENCE_ENCODING_VERSION;
// Compression can change which whole Cases fit without changing the record format
pub(super) const COMPRESSION_POLICY_VERSION: u32 = 2;
// Level 3 reduces repeated evidence while retaining a fast streaming encoder
const CASE_COMPRESSION_LEVEL: u32 = 3;
// Preserve the numeric manifest schema while pinning all-Cases mode in the plan
pub(super) const STREAM_ALL_CASES: u64 = u64::MAX;
const RECORD_BUFFER_CAPACITY: usize = 64 * 1024;
// Reserve compressor state and both live 64 KiB buffers for each active member
const COMPRESSOR_MEMORY_BYTES: u64 = 2 * 1024 * 1024;
/// Exact aggregate selection, retention, omission, and byte totals for Case evidence
#[derive(Clone, Copy, Debug, Serialize)]
pub(super) struct EvidenceCoverage {
    pub(super) encoding_version: u32,
    pub(super) selected_cases: u64,
    pub(super) retained_cases: u64,
    pub(super) omitted_cases: u64,
    /// Physical gzip bytes retained within the aggregate budget
    pub(super) retained_bytes: u64,
    /// Physical gzip bytes omitted because the aggregate budget was exceeded
    pub(super) omitted_bytes: u64,
    /// Logical JSONL bytes represented by retained gzip members
    pub(super) raw_retained_bytes: u64,
    /// Logical JSONL bytes represented by omitted gzip members
    pub(super) raw_omitted_bytes: u64,
    /// Maximum physical gzip bytes retained
    pub(super) budget_bytes: u64,
}

impl Default for EvidenceCoverage {
    fn default() -> Self {
        Self {
            encoding_version: ENCODING_VERSION,
            selected_cases: 0,
            retained_cases: 0,
            omitted_cases: 0,
            retained_bytes: 0,
            omitted_bytes: 0,
            raw_retained_bytes: 0,
            raw_omitted_bytes: 0,
            budget_bytes: 0,
        }
    }
}

/// Stable sidecar identity and whole-Case retention outcome
pub(super) struct EvidenceRecordResult {
    pub(super) case_id: String,
    pub(super) retained: bool,
    /// Logical uncompressed JSONL bytes
    pub(super) encoded_bytes: u64,
    /// Physical bytes in this Case's standalone gzip member
    pub(super) compressed_bytes: u64,
}

/// Standalone gzip member pre-compressed on a recovery worker thread
pub(super) struct PrecompressedEvidence {
    pub(super) case_id: String,
    pub(super) encoded_bytes: u64,
    pub(super) compressed_bytes: u64,
    pub(super) ordinal: u64,
    file: File,
}

/// Publish and compress one standalone Case gzip member into a private temporary file
pub(super) fn precompress_case_member(
    case: EvidenceInput<'_>,
    scope: &Value,
    ordinal: u64,
    available: u64,
    temporary_parent: &Path,
    memory: Option<&MemoryBudget>,
) -> io::Result<PrecompressedEvidence> {
    let _lease = memory
        .map(|budget| budget.try_reserve(MemoryClass::Publication, COMPRESSOR_MEMORY_BYTES))
        .transpose()
        .map_err(io::Error::other)?;
    let mut file = tempfile::tempfile_in(temporary_parent)?;
    let member = MemberWriter {
        writer: BufWriter::with_capacity(RECORD_BUFFER_CAPACITY, &mut file),
        available,
        total_bytes: 0,
    };
    let encoder = GzEncoder::new(member, Compression::new(CASE_COMPRESSION_LEVEL));
    let mut buffered = BufWriter::with_capacity(RECORD_BUFFER_CAPACITY, encoder);
    let usage = match case {
        EvidenceInput::Resident(resident) => {
            write_published_case_single_threaded(resident, scope, ordinal, &mut buffered, memory)?
        }
        EvidenceInput::Stored(graph) => {
            graph.write_published_case(scope, ordinal, &mut buffered, memory)?
        }
    };
    let encoder = buffered
        .into_inner()
        .map_err(io::IntoInnerError::into_error)?;
    let mut member = encoder.finish()?;
    member.flush()?;
    let compressed_bytes = member.total_bytes;
    drop(member);
    Ok(PrecompressedEvidence {
        case_id: usage.case_id,
        encoded_bytes: usage.encoded_bytes,
        compressed_bytes,
        ordinal,
        file,
    })
}

/// Only complete gzip members advance the published coverage and file position
pub(super) struct EvidenceSidecar {
    file: File,
    coverage: EvidenceCoverage,
    memory: Option<MemoryBudget>,
}

#[derive(Clone, Copy)]
pub(super) enum EvidenceInput<'a> {
    Resident(&'a Case),
    Stored(&'a DiskGraph),
}

impl<'a> From<&'a Case> for EvidenceInput<'a> {
    fn from(case: &'a Case) -> Self {
        Self::Resident(case)
    }
}

impl EvidenceSidecar {
    pub(super) fn new(
        staging: &Path,
        budget_bytes: u64,
        memory: Option<&MemoryBudget>,
    ) -> io::Result<Self> {
        let _lease = memory
            .map(|budget| budget.try_reserve(MemoryClass::Publication, COMPRESSOR_MEMORY_BYTES))
            .transpose()
            .map_err(io::Error::other)?;
        let path = staging.join(SIDECAR_FILE_NAME);
        let mut file = File::options().write(true).create_new(true).open(&path)?;
        let empty_member = GzEncoder::new(Vec::new(), Compression::fast()).finish()?;
        let empty_member_bytes = u64::try_from(empty_member.len())
            .map_err(|_| io::Error::other("empty gzip member length exceeds u64"))?;
        let mut coverage = EvidenceCoverage {
            budget_bytes,
            ..EvidenceCoverage::default()
        };
        if empty_member_bytes <= budget_bytes {
            file.write_all(&empty_member)?;
            coverage.retained_bytes = empty_member_bytes;
        }
        Ok(Self {
            file,
            coverage,
            memory: memory.cloned(),
        })
    }

    pub(super) fn record_case<'a>(
        &mut self,
        case: impl Into<EvidenceInput<'a>>,
        scope: &Value,
    ) -> Result<EvidenceRecordResult, Box<dyn Error>> {
        // Keep both accumulated lengths and the next ordinal provisional until
        // the trailer, final buffer flush and all counter updates have succeeded
        let mut next = self.coverage;
        let result = next.append(&mut self.file, case.into(), scope, self.memory.as_ref());
        if !matches!(&result, Ok(member) if member.retained) {
            // An over-budget disposable member or failed write can have a prefix
            // on disk. Roll back that prefix before permitting another append
            let end = self.coverage.retained_bytes;
            let rewind = self
                .file
                .set_len(end)
                .and_then(|()| self.file.seek(SeekFrom::Start(end)));
            if let Err(rollback) = rewind {
                let Err(primary) = result else {
                    return Err(rollback.into());
                };
                return Err(io::Error::new(
                    primary.kind(),
                    format!("{primary} (evidence rollback also failed: {rollback})"),
                )
                .into());
            }
        }
        let member = result?;
        self.coverage = next;
        Ok(member)
    }

    pub(super) fn record_precompressed(
        &mut self,
        mut pre: PrecompressedEvidence,
    ) -> Result<EvidenceRecordResult, Box<dyn Error>> {
        let mut next = self.coverage;
        let result: io::Result<EvidenceRecordResult> = (|| {
            next.selected_cases = evidence_add(next.selected_cases, 1)?;
            if next.selected_cases != pre.ordinal {
                return Err(io::Error::other("precompressed evidence ordinal mismatch"));
            }
            let retained_end = evidence_add(next.retained_bytes, pre.compressed_bytes)?;
            let retained = retained_end <= next.budget_bytes;
            if retained {
                pre.file.seek(SeekFrom::Start(0))?;
                let copied = io::copy(&mut pre.file, &mut self.file)?;
                if copied != pre.compressed_bytes {
                    return Err(io::Error::other("short copy of precompressed evidence"));
                }
                next.retained_cases = evidence_add(next.retained_cases, 1)?;
                next.retained_bytes = retained_end;
                next.raw_retained_bytes = evidence_add(next.raw_retained_bytes, pre.encoded_bytes)?;
            } else {
                next.omitted_cases = evidence_add(next.omitted_cases, 1)?;
                next.omitted_bytes = evidence_add(next.omitted_bytes, pre.compressed_bytes)?;
                next.raw_omitted_bytes = evidence_add(next.raw_omitted_bytes, pre.encoded_bytes)?;
            }
            Ok(EvidenceRecordResult {
                case_id: pre.case_id,
                retained,
                encoded_bytes: pre.encoded_bytes,
                compressed_bytes: pre.compressed_bytes,
            })
        })();
        if !matches!(&result, Ok(member) if member.retained) {
            let end = self.coverage.retained_bytes;
            let rewind = self
                .file
                .set_len(end)
                .and_then(|()| self.file.seek(SeekFrom::Start(end)));
            if let Err(rollback) = rewind {
                let Err(primary) = result else {
                    return Err(rollback.into());
                };
                return Err(io::Error::new(
                    primary.kind(),
                    format!("{primary} (evidence rollback also failed: {rollback})"),
                )
                .into());
            }
        }
        let member = result?;
        self.coverage = next;
        Ok(member)
    }

    pub(super) const fn coverage(&self) -> EvidenceCoverage {
        self.coverage
    }

    pub(super) fn finish(&mut self) -> io::Result<()> {
        self.file.flush()?;
        if self.file.metadata()?.len() != self.coverage.retained_bytes {
            return Err(io::Error::other(
                "evidence length differs from committed members",
            ));
        }
        self.file.sync_all()
    }
}

impl EvidenceCoverage {
    fn append(
        &mut self,
        file: &mut File,
        case: EvidenceInput<'_>,
        scope: &Value,
        memory: Option<&MemoryBudget>,
    ) -> io::Result<EvidenceRecordResult> {
        self.selected_cases = evidence_add(self.selected_cases, 1)?;
        let available = self
            .budget_bytes
            .checked_sub(self.retained_bytes)
            .ok_or_else(|| io::Error::other("invalid retained evidence length"))?;
        let (usage, compressed_bytes) =
            write_case_member(file, case, scope, self.selected_cases, available, memory)?;
        let retained_end = evidence_add(self.retained_bytes, compressed_bytes)?;
        let retained = retained_end <= self.budget_bytes;
        if retained {
            self.retained_cases = evidence_add(self.retained_cases, 1)?;
            self.retained_bytes = retained_end;
            self.raw_retained_bytes = evidence_add(self.raw_retained_bytes, usage.encoded_bytes)?;
        } else {
            self.omitted_cases = evidence_add(self.omitted_cases, 1)?;
            self.omitted_bytes = evidence_add(self.omitted_bytes, compressed_bytes)?;
            self.raw_omitted_bytes = evidence_add(self.raw_omitted_bytes, usage.encoded_bytes)?;
        }
        Ok(EvidenceRecordResult {
            case_id: usage.case_id,
            retained,
            encoded_bytes: usage.encoded_bytes,
            compressed_bytes,
        })
    }
}

fn write_case_member(
    file: &mut File,
    case: EvidenceInput<'_>,
    scope: &Value,
    ordinal: u64,
    available: u64,
    memory: Option<&MemoryBudget>,
) -> io::Result<(l2_workbench::evidence::PublishedCaseUsage, u64)> {
    let _lease = memory
        .map(|budget| budget.try_reserve(MemoryClass::Publication, COMPRESSOR_MEMORY_BYTES))
        .transpose()
        .map_err(io::Error::other)?;
    // Buffer both sides of the compressor so tiny JSON writes never reach the file
    let member = MemberWriter {
        writer: BufWriter::with_capacity(RECORD_BUFFER_CAPACITY, file),
        available,
        total_bytes: 0,
    };
    let encoder = GzEncoder::new(member, Compression::new(CASE_COMPRESSION_LEVEL));
    let mut buffered = BufWriter::with_capacity(RECORD_BUFFER_CAPACITY, encoder);
    let usage = match case {
        EvidenceInput::Resident(resident) => {
            write_published_case(resident, scope, ordinal, &mut buffered, memory)?
        }
        EvidenceInput::Stored(graph) => {
            graph.write_published_case(scope, ordinal, &mut buffered, memory)?
        }
    };
    let encoder = buffered
        .into_inner()
        .map_err(io::IntoInnerError::into_error)?;
    let mut member = encoder.finish()?;
    member.flush()?;
    Ok((usage, member.total_bytes))
}

fn evidence_add(value: u64, increment: u64) -> io::Result<u64> {
    value
        .checked_add(increment)
        .ok_or_else(|| io::Error::other("evidence coverage count overflow"))
}

struct MemberWriter<'a> {
    writer: BufWriter<&'a mut File>,
    available: u64,
    total_bytes: u64,
}

impl Write for MemberWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let length = u64::try_from(bytes.len())
            .map_err(|_| io::Error::other("compressed chunk length exceeds u64"))?;
        let end = evidence_add(self.total_bytes, length)?;
        if end <= self.available {
            self.writer.write_all(bytes)?;
        }
        // Continue measuring omitted members exactly. A storage error above
        // always escapes, even when a later chunk would exceed the policy
        self.total_bytes = end;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}
