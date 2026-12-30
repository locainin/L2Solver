//! Scratch storage for independently parsed frames across ordered physical sources

mod storage;

use super::{
    RecordAssemblyOutcome, RecordError, RecordGroupOutcome, RecordLimits, RecordParseReport,
    RecordReference, SequenceCompletion, budget::charge_report_bytes, finish_receipt,
    materialize_layout, prepare_group,
};
use crate::protocol::{ByteRange, ParsedRecord, RecordInput, RecordSchema};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io;
use storage::Rows;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Ordered parse results for independent frames backed by a disposable database
///
/// The serialized representation contains logical rows and never a temporary path
/// The caller rechecks restored rows against the immutable source and frozen rule
#[derive(Serialize, Deserialize)]
#[serde(transparent)]
pub struct RecordRunIndex {
    rows: Rows,
    // A decoded index is inert until compared with an independently parsed prefix
    #[serde(skip)]
    proof: Option<Binding>,
}

#[derive(Default)]
struct Binding {
    schema: Option<RecordSchema>,
    inputs: Vec<Source>,
}

// The index uses monotonic coordinates without concatenating physical inputs
// Only inputs with accepted parses need a binding, so gaps in their IDs are valid
struct Source {
    input_index: usize,
    length: usize,
    base: usize,
    first_record: usize,
    end: usize,
    bytes: Sha256,
}

impl Binding {
    fn observe(
        &mut self,
        input_index: usize,
        source: &[u8],
        start: usize,
        end: usize,
        first_record: usize,
    ) -> Result<usize> {
        if self
            .inputs
            .last()
            .is_none_or(|prev| input_index > prev.input_index)
        {
            let base = self
                .inputs
                .last()
                .map_or(Some(0), |prev| prev.base.checked_add(prev.length))
                .ok_or(RecordError::InvalidReport)?;
            self.inputs
                .try_reserve(1)
                .map_err(|_| RecordError::AllocationFailed)?;
            self.inputs.push(Source {
                input_index,
                length: source.len(),
                base,
                first_record,
                end: 0,
                bytes: Sha256::new(),
            });
        }
        let current = self.inputs.last_mut().ok_or(RecordError::InvalidReport)?;
        if (input_index, source.len()) != (current.input_index, current.length)
            || start < current.end
        {
            return Err(RecordError::InvalidReport.into());
        }
        // Include skipped siblings so one digest per input binds every referenced byte
        current.bytes.update(
            source
                .get(current.end..end)
                .ok_or(RecordError::InvalidReport)?,
        );
        current.end = end;
        Ok(current
            .base
            .checked_add(start)
            .ok_or(RecordError::InvalidReport)?)
    }

    fn validate(&self, sources: &[RecordInput<'_>], schema: &RecordSchema) -> Result<()> {
        if self
            .schema
            .as_ref()
            .is_some_and(|expected| schema != expected)
        {
            return Err(RecordError::InvalidReport.into());
        }
        for input in &self.inputs {
            let bytes = sources
                .get(input.input_index)
                .ok_or(RecordError::InvalidReport)?
                .bytes();
            let prefix = bytes.get(..input.end).ok_or(RecordError::InvalidReport)?;
            if bytes.len() != input.length
                || input.bytes.clone().finalize() != Sha256::digest(prefix)
            {
                return Err(RecordError::InvalidReport.into());
            }
        }
        Ok(())
    }

    fn resolve(
        &self,
        id: usize,
        start: usize,
        payload: usize,
        end: usize,
        sequence: u64,
    ) -> Result<(usize, ParsedRecord)> {
        // Rebase each part to its physical input before creating any public receipt
        let position = self
            .inputs
            .partition_point(|input| input.first_record <= id);
        let input = position
            .checked_sub(1)
            .and_then(|idx| self.inputs.get(idx))
            .ok_or(RecordError::InvalidReport)?;
        let relative = |offset: usize| {
            offset
                .checked_sub(input.base)
                .ok_or(RecordError::InvalidReport)
        };
        let end = relative(end)?;
        if end > input.end {
            return Err(RecordError::InvalidReport.into());
        }
        Ok((
            input.input_index,
            ParsedRecord {
                index: id - input.first_record,
                identifier: Vec::new(),
                sequence,
                record: ByteRange {
                    start: relative(start)?,
                    end,
                },
                payload: ByteRange {
                    start: relative(payload)?,
                    end,
                },
            },
        ))
    }
}

// Absolute coordinates let assembly refer to the original run without a second
// descriptor, digest and schema copy for each independently parsed frame
#[derive(Serialize, Deserialize)]
struct Span(usize, usize, usize, Vec<u8>, u64);

impl RecordRunIndex {
    /// Open an anonymous index for a single assembly
    ///
    /// # Errors
    /// Fails when scratch storage cannot be initialized
    pub fn new() -> Result<Self> {
        Ok(Self {
            rows: Rows::open()?,
            proof: Some(Binding::default()),
        })
    }

    /// Append a strictly parsed observation in ascending source order
    ///
    /// `input_index` names the physical source in the final assembly input list
    /// `start` is relative to that source, including any unselected frames
    ///
    /// # Errors
    /// Rejects invalid coordinates, record or metadata limits and storage failures
    pub fn append(
        &mut self,
        input_index: usize,
        source: &[u8],
        start: usize,
        report: &RecordParseReport,
        limits: RecordLimits,
    ) -> Result<()> {
        let proof = self.proof.as_ref().ok_or(RecordError::InvalidReport)?;
        let end = start
            .checked_add(report.input_length())
            .ok_or(RecordError::InvalidReport)?;
        let frame = source.get(start..end).ok_or(RecordError::InvalidReport)?;
        if proof
            .schema
            .as_ref()
            .is_some_and(|schema| schema != report.schema())
            || crate::sha256(frame) != report.input_sha256()
        {
            return Err(RecordError::InvalidReport.into());
        }
        let count = self.rows.count.saturating_add(report.records().len());
        if count > limits.max_records {
            return Err(RecordError::TooManyRecords {
                count: u64::try_from(count).unwrap_or(u64::MAX),
                maximum: limits.max_records,
            }
            .into());
        }
        let mut metadata = self.rows.metadata;
        charge_report_bytes(&mut metadata, report.metadata_bytes(), limits, &mut None)?;
        // A failed insert invalidates this scratch index. An incomplete frame
        // can never contribute bytes through a later assemble call
        let mut proof = self.proof.take().ok_or(RecordError::InvalidReport)?;
        proof.schema.get_or_insert_with(|| report.schema().clone());
        let start = proof.observe(input_index, source, start, end, self.rows.count)?;
        for record in report.records() {
            let absolute =
                |offset: usize| start.checked_add(offset).ok_or(RecordError::InvalidReport);
            self.rows.insert(&Span(
                absolute(record.record.start)?,
                absolute(record.payload.start)?,
                absolute(record.payload.end)?,
                record.identifier.clone(),
                record.sequence,
            ))?;
        }
        self.proof = Some(proof);
        Ok(())
    }

    /// Number of parsed records across all committed pages
    #[must_use]
    pub const fn record_count(&self) -> usize {
        self.rows.count
    }

    /// Logical storage of parsed ranges and identifiers used for aggregate admission
    #[must_use]
    pub const fn metadata_bytes(&self) -> usize {
        self.rows.metadata
    }

    /// Validate a restored index against the original source and parser
    ///
    /// # Errors
    /// Rejects unmatched rows and witnesses that were themselves deserialized
    pub fn validate_restored(&mut self, rebuilt: Self) -> Result<()> {
        if rebuilt.proof.is_none() || !self.rows.matches(&rebuilt.rows) {
            return Err(RecordError::InvalidReport.into());
        }
        self.proof = rebuilt.proof;
        Ok(())
    }

    fn check_limits(
        &self,
        length: usize,
        schema: &RecordSchema,
        limits: RecordLimits,
    ) -> Result<()> {
        super::validate_limits(limits)?;
        super::super::parse::validate_schema(schema, limits)?;
        if length > limits.max_input_bytes {
            return Err(RecordError::InputTooLarge {
                length,
                maximum: limits.max_input_bytes,
            }
            .into());
        }
        if self.rows.count > limits.max_records {
            return Err(RecordError::TooManyRecords {
                count: u64::try_from(self.rows.count).unwrap_or(u64::MAX),
                maximum: limits.max_records,
            }
            .into());
        }
        if self.rows.metadata > limits.max_report_bytes {
            return Err(RecordError::ReportTooLarge {
                bytes: self.rows.metadata,
                maximum: limits.max_report_bytes,
            }
            .into());
        }
        Ok(())
    }

    /// Resolve sequence order across every frame, retaining offsets in each source
    ///
    /// # Errors
    /// Rejects damaged rows, invalid ranges, resource exhaustion and storage failures
    pub fn assemble(
        self,
        sources: &[RecordInput<'_>],
        schema: &RecordSchema,
        limits: RecordLimits,
    ) -> Result<RecordAssemblyOutcome> {
        let input_length = sources
            .iter()
            .try_fold(0usize, |sum, s| sum.checked_add(s.bytes().len()))
            .ok_or(RecordError::InvalidReport)?;
        self.check_limits(input_length, schema, limits)?;
        let proof = self.proof.ok_or(RecordError::InvalidReport)?;
        proof.validate(sources, schema)?;
        let mut assembly = RecordAssemblyOutcome {
            input_count: sources.len(),
            input_length,
            output_bytes: 0,
            terminal_sequence: schema.terminal_sequence,
            report_bytes: self.rows.metadata,
            groups: Vec::new(),
        };
        let mut group = Vec::new();
        let mut identifier = Vec::new();
        let mut seen = 0;
        // SQLite supplies opaque identifier order and unsigned sequence order
        // Only one group's parse metadata must coexist with the final outputs
        self.rows
            .ordered(|id, Span(start, payload, end, key, sequence)| {
                if key.len() > limits.max_identifier_bytes {
                    return Err(RecordError::InvalidReport.into());
                }
                if key != identifier {
                    if !group.is_empty() {
                        append_group(&mut assembly, &identifier, &group, sources, schema, limits)?;
                        group.clear();
                    }
                    identifier = key;
                }
                group
                    .try_reserve(1)
                    .map_err(|_| RecordError::AllocationFailed)?;
                group.push(proof.resolve(id, start, payload, end, sequence)?);
                seen += 1;
                Ok(())
            })?;
        if seen != self.rows.count {
            return Err(io::Error::other("record index lost committed rows").into());
        }
        if !group.is_empty() {
            append_group(&mut assembly, &identifier, &group, sources, schema, limits)?;
        }
        Ok(assembly)
    }
}

fn append_group(
    assembly: &mut RecordAssemblyOutcome,
    identifier: &[u8],
    group: &[(usize, ParsedRecord)],
    sources: &[RecordInput<'_>],
    schema: &RecordSchema,
    limits: RecordLimits,
) -> Result<()> {
    if assembly.groups.len() >= limits.max_groups {
        return Err(RecordError::TooManyGroups {
            count: assembly.groups.len() + 1,
            maximum: limits.max_groups,
        }
        .into());
    }
    charge_report_bytes(
        &mut assembly.report_bytes,
        size_of::<RecordGroupOutcome>(),
        limits,
        &mut None,
    )?;
    let mut refs = Vec::new();
    refs.try_reserve_exact(group.len())
        .map_err(|_| RecordError::AllocationFailed)?;
    refs.extend(group.iter().map(|(input_index, record)| RecordReference {
        input_index: *input_index,
        record,
    }));
    let prepared = prepare_group(
        identifier,
        &refs,
        SequenceCompletion {
            sequence_base: schema.sequence_base,
            terminal_sequence: schema.terminal_sequence,
        },
        limits,
        assembly.output_bytes,
        &mut assembly.report_bytes,
        &mut None,
    )?;
    let bytes = materialize_layout(sources, &prepared.layout, prepared.output_length)?;
    let mut receipt = prepared.receipt;
    finish_receipt(&mut receipt, &bytes);
    assembly.output_bytes += bytes.len();
    assembly
        .groups
        .try_reserve(1)
        .map_err(|_| RecordError::AllocationFailed)?;
    assembly.groups.push(RecordGroupOutcome {
        receipt,
        candidate_bytes: bytes,
    });
    Ok(())
}
