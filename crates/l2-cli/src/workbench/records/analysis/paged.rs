//! Incremental preparation of frozen selections across ordered physical sources

mod receipt;
pub(in crate::workbench::records) use receipt::Coverage;

use super::{
    RecordError, RecordLimits, RecordRun, RecordSchema, is_structural_rejection,
    remaining_parse_limits, selected, too_many_records,
};
use crate::workbench::framing_materialize::PAGE_BYTES;
use l2_workbench::{
    evidence::Case,
    protocol::{RecordRunIndex, parse_records_with_limits},
    recovery::RecoveryCandidateId,
};
use serde::{Deserialize, Serialize};
use std::error::Error;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::workbench) struct RecordCursor {
    pub(in crate::workbench) candidate: RecoveryCandidateId,
    // Admission depends on the verified executor budget, never a saved value
    #[serde(skip)]
    limits: RecordLimits,
    sources: Vec<Source>,
    current_input: usize,
    next_frame: usize,
    selected: usize,
    records: RecordRunIndex,
    rejected: Vec<Rejection>,
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Source {
    node: u64,
    selected: usize,
    rejected: usize,
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Rejection {
    input_index: usize,
    frame_index: usize,
    error: RecordError,
}

impl RecordCursor {
    pub(in crate::workbench) fn start(
        case: &Case,
        candidate: RecoveryCandidateId,
        nodes: &[u64],
        limits: RecordLimits,
    ) -> Result<Option<Self>> {
        let mut has_run = false;
        let mut frames = 0usize;
        for &node in nodes {
            let source = case.node(node).ok_or(RecordError::InvalidReport)?;
            let count = if source.kind == RecordRun::KIND {
                has_run = true;
                RecordRun::deserialize(&source.details)?.frame_count
            } else {
                1
            };
            frames = frames
                .checked_add(count)
                .ok_or(RecordError::InvalidReport)?;
        }
        if !has_run || frames <= RecordRun::INLINE_FRAMES {
            return Ok(None);
        }
        let bytes = size_of::<Source>().saturating_mul(nodes.len());
        if bytes > limits.max_report_bytes {
            return Err(RecordError::ReportTooLarge {
                bytes,
                maximum: limits.max_report_bytes,
            }
            .into());
        }
        let mut sources = Vec::new();
        sources
            .try_reserve_exact(nodes.len())
            .map_err(|_| RecordError::AllocationFailed)?;
        sources.extend(nodes.iter().map(|&node| Source {
            node,
            selected: 0,
            rejected: 0,
        }));
        Ok(Some(Self {
            candidate,
            limits,
            sources,
            current_input: 0,
            next_frame: 0,
            selected: 0,
            records: RecordRunIndex::new()?,
            rejected: Vec::new(),
        }))
    }

    pub(in crate::workbench) fn validate(
        &mut self,
        case: &Case,
        nodes: &[u64],
        schema: &RecordSchema,
        limits: RecordLimits,
    ) -> Result<()> {
        // An untrusted checkpoint must match every source, span, rejection and
        // cursor coordinate, including a boundary before the next input starts
        let mut proof =
            Self::start(case, self.candidate, nodes, limits)?.ok_or(RecordError::InvalidReport)?;
        let target = (self.current_input, self.next_frame);
        if target == (0, 0) || self.current_input >= nodes.len() {
            return Err(RecordError::InvalidReport.into());
        }
        while (proof.current_input, proof.next_frame) < target {
            if proof.advance(case, schema)? {
                return Err(RecordError::InvalidReport.into());
            }
        }
        if (proof.current_input, proof.next_frame) != target
            || self.sources != proof.sources
            || self.selected != proof.selected
            || self.rejected != proof.rejected
        {
            return Err(RecordError::InvalidReport.into());
        }
        self.limits = limits;
        self.records.validate_restored(proof.records)
    }

    pub(in crate::workbench) fn advance(
        &mut self,
        case: &Case,
        schema: &RecordSchema,
    ) -> Result<bool> {
        let limits = self.limits;
        let id = self
            .sources
            .get(self.current_input)
            .ok_or(RecordError::InvalidReport)?
            .node;
        let (node, bytes) = selected::bytes(case, id)?;
        if node.kind == RecordRun::KIND {
            let run = RecordRun::deserialize(&node.details)?;
            // The immutable source is rechecked once per run, including on replay
            if self.next_frame == 0 {
                run.validate(case, node, bytes)?;
            }
            if !(2..=PAGE_BYTES).contains(&run.frame_width) || self.next_frame >= run.frame_count {
                return Err(RecordError::InvalidReport.into());
            }
            let end = (self.next_frame + PAGE_BYTES / run.frame_width).min(run.frame_count);
            for ordinal in self.next_frame..end {
                let start = ordinal * run.frame_width;
                let frame = bytes
                    .get(start..start + run.frame_width)
                    .ok_or(RecordError::InvalidReport)?;
                if run.selects(frame) {
                    self.parse(bytes, frame, ordinal, schema, limits)?;
                }
            }
            self.next_frame = end;
            if end < run.frame_count {
                return Ok(false);
            }
            if self
                .sources
                .get(self.current_input)
                .map(|source| source.selected)
                != Some(run.selected)
            {
                return Err(RecordError::InvalidReport.into());
            }
        } else {
            // A materialized sibling is one independent strict parse
            self.parse(bytes, bytes, 0, schema, limits)?;
        }
        self.current_input += 1;
        self.next_frame = 0;
        Ok(self.current_input == self.sources.len())
    }

    fn parse(
        &mut self,
        bytes: &[u8],
        frame: &[u8],
        ordinal: usize,
        schema: &RecordSchema,
        limits: RecordLimits,
    ) -> Result<()> {
        let source = self
            .sources
            .get_mut(self.current_input)
            .ok_or(RecordError::InvalidReport)?;
        let used = self.records.record_count();
        if used >= limits.max_records && super::part_has_records(frame, schema, None) != Some(false)
        {
            return Err(too_many_records(used.saturating_add(1), limits.max_records).into());
        }
        let remaining = remaining_parse_limits(limits, used, self.records.metadata_bytes());
        match parse_records_with_limits(frame, schema, remaining) {
            Ok(report) => self.records.append(
                self.current_input,
                bytes,
                ordinal * frame.len(),
                &report,
                limits,
            )?,
            Err(error) if is_structural_rejection(&error) => {
                // Rejections and their terminal omissions share the report budget
                let required = rejection_bytes(self.rejected.len().saturating_add(1))
                    .saturating_add(self.records.metadata_bytes());
                if required > limits.max_report_bytes {
                    return Err(RecordError::ReportTooLarge {
                        bytes: required,
                        maximum: limits.max_report_bytes,
                    }
                    .into());
                }
                self.rejected
                    .try_reserve(1)
                    .map_err(|_| RecordError::AllocationFailed)?;
                self.rejected.push(Rejection {
                    input_index: self.selected,
                    frame_index: ordinal,
                    error,
                });
                source.rejected += 1;
            }
            Err(error) => return Err(error.into()),
        }
        self.selected += 1;
        source.selected += 1;
        Ok(())
    }
}

const fn rejection_bytes(count: usize) -> usize {
    count.saturating_mul(size_of::<Rejection>() + size_of::<super::RejectedInput>())
}
