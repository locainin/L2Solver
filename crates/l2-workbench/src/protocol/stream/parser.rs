mod records;

use super::super::{
    FramingKind, MessageContext, ProtocolError, ProtocolLimits, sampling::validate_limits,
};
use super::gaps::PreparedGap;
use super::mapping::collect_source_origins;
use super::model::{
    CANDIDATE_ASSUMPTION, CURRENT_CHECKPOINT_VERSION, CandidateState, StreamAmbiguity,
    StreamExtractionReport, StreamMessageParser, StreamTransitionState,
};
use super::origin_index::SourceOriginIndex;
use super::planning::CandidatePlan;
use super::report_budget::{add_storage, parser_base_storage};
use crate::protocol::report_size::{SHA256_HEX_BYTES, transition_metadata_bytes};
use crate::reconstruction::Origin;
use std::collections::HashSet;

struct PreparedChunk {
    end: usize,
    total_input_bytes: usize,
    source_origins: Vec<Origin>,
    gap: Option<PreparedGap>,
    append_pending: bool,
    retained_bytes_after: usize,
    candidate_plans: Vec<CandidatePlan>,
}

impl StreamMessageParser {
    /// Start a parser with competing caller-selected framing interpretations
    ///
    /// Offsets are relative to the reconstructed stream and begin at zero
    ///
    /// # Errors
    /// Rejects invalid context, candidates, or budgets
    pub fn new(
        context: MessageContext,
        generation_ambiguous: bool,
        sequence_ambiguous: bool,
        framings: Vec<FramingKind>,
        limits: ProtocolLimits,
    ) -> Result<Self, ProtocolError> {
        validate_limits(limits)?;
        if !context.is_valid() {
            return Err(ProtocolError::InvalidContext {
                sample: context.session,
            });
        }
        validate_stream_framings(&framings, limits)?;
        let mut states = Vec::with_capacity(framings.len());
        for framing in framings {
            let delimiter_scanned_to =
                matches!(framing, FramingKind::Delimiter { .. }).then_some(0);
            states.push(CandidateState {
                framing,
                active: true,
                buffer_start: 0,
                buffer: Vec::new(),
                delimiter_scanned_to,
            });
        }
        let retained_bytes = parser_base_storage(&context, states.len(), limits.max_report_bytes)?;
        Ok(Self {
            context,
            ambiguity: StreamAmbiguity {
                generation: generation_ambiguous,
                sequence: sequence_ambiguous,
            },
            limits,
            candidates: states,
            source_origins: SourceOriginIndex::default(),
            messages: Vec::new(),
            transitions: Vec::new(),
            next_offset: 0,
            total_input_bytes: 0,
            retained_bytes,
            checkpoint_version: CURRENT_CHECKPOINT_VERSION,
            pending_unparsed: None,
            omitted_candidates: 0,
            finalized: false,
            needs_validation: false,
        })
    }

    /// Append the next contiguous reconstructed byte chunk and its source ranges
    ///
    /// A sequence discontinuity is retained as a transition and stops all
    /// candidates because no boundary can be assigned safely after missing bytes
    ///
    /// # Errors
    /// Rejects invalid source maps, offsets, or configured resource budgets
    /// Input byte limits are checked before inspecting the incoming source map
    /// An interrupted commit is validated before a later operation can reuse it
    pub fn push_chunk(
        &mut self,
        offset: usize,
        bytes: &[u8],
        origins: &[Origin],
    ) -> Result<(), ProtocolError> {
        self.validate_state()?;
        if self.finalized {
            return Err(ProtocolError::ParserFinalized);
        }
        if bytes.is_empty() {
            return Ok(());
        }
        let prepared = self.prepare_chunk(offset, bytes, origins)?;
        // A later record allocation can fail after earlier records have committed
        self.needs_validation = true;
        for origin in &prepared.source_origins {
            self.source_origins.insert(origin)?;
        }
        self.next_offset = prepared.end;
        self.total_input_bytes = prepared.total_input_bytes;
        if let Some(gap) = prepared.gap {
            self.commit_gap(gap, prepared.retained_bytes_after);
        } else if prepared.append_pending {
            let pending = self
                .pending_unparsed
                .as_mut()
                .ok_or(ProtocolError::InvalidParserState)?;
            pending.bytes.extend_from_slice(bytes);
            self.retained_bytes = prepared.retained_bytes_after;
        } else {
            for plan in prepared.candidate_plans {
                self.apply_candidate_plan(bytes, plan)?;
            }
            // Preflight budgeted the net post-release total across all candidates in this chunk
            self.check_retained_budget(self.retained_bytes)?;
            debug_assert_eq!(self.retained_bytes, prepared.retained_bytes_after);
        }
        self.needs_validation = false;
        Ok(())
    }

    fn prepare_chunk(
        &mut self,
        offset: usize,
        bytes: &[u8],
        origins: &[Origin],
    ) -> Result<PreparedChunk, ProtocolError> {
        let end = offset
            .checked_add(bytes.len())
            .ok_or(ProtocolError::StreamOffsetOverflow)?;
        if offset < self.next_offset {
            return Err(ProtocolError::OutOfOrderChunk {
                offset,
                next_offset: self.next_offset,
            });
        }
        // Reject oversized chunks before source-map validation or Origin copies
        let total_input_bytes = self.next_input_length(bytes.len())?;
        let source_origins = collect_source_origins(offset, end, origins)?;
        let gap_estimate = if offset > self.next_offset {
            // Preflight durable rows before copying the newly observed tail
            Some(self.estimate_gap()?)
        } else {
            None
        };
        let append_pending = self.pending_unparsed.is_some() && gap_estimate.is_none();
        let candidate_plans = if gap_estimate.is_none() && !append_pending {
            self.plan_candidates(bytes)?
        } else {
            Vec::new()
        };
        let retained_bytes_after = self.reserve_chunk_report(
            bytes,
            &source_origins,
            gap_estimate.as_ref(),
            &candidate_plans,
        )?;
        let gap = gap_estimate
            .as_ref()
            .map(|estimate| self.prepare_gap(offset, bytes, estimate.transition_count))
            .transpose()?;
        Ok(PreparedChunk {
            end,
            total_input_bytes,
            source_origins,
            gap,
            append_pending,
            retained_bytes_after,
            candidate_plans,
        })
    }

    fn next_input_length(&self, chunk_length: usize) -> Result<usize, ProtocolError> {
        let total = self.total_input_bytes.checked_add(chunk_length).ok_or(
            ProtocolError::TotalBytesTooLarge {
                total: usize::MAX,
                maximum: self.limits.max_run_bytes,
            },
        )?;
        if total > self.limits.max_run_bytes {
            return Err(ProtocolError::RunTooLarge {
                sample: self.context.session,
                length: total,
                maximum: self.limits.max_run_bytes,
            });
        }
        if total > self.limits.max_total_bytes {
            return Err(ProtocolError::TotalBytesTooLarge {
                total,
                maximum: self.limits.max_total_bytes,
            });
        }
        Ok(total)
    }

    /// Retain incomplete candidate tails and close this parser
    ///
    /// # Errors
    /// Returns an error only when serialized evidence cannot be represented
    pub fn finalize(&mut self) -> Result<(), ProtocolError> {
        self.validate_state()?;
        if self.finalized {
            return Ok(());
        }
        if self.pending_unparsed.is_some() {
            self.finalize_pending_tail()?;
            self.finalized = true;
            return Ok(());
        }
        let transition_count = self
            .candidates
            .iter()
            .filter(|state| state.active && !state.buffer.is_empty())
            .count();
        let mut added_metadata = 0_usize;
        for state in self
            .candidates
            .iter()
            .filter(|state| state.active && !state.buffer.is_empty())
        {
            let end = state
                .buffer_start
                .checked_add(state.buffer.len())
                .ok_or(ProtocolError::StreamOffsetOverflow)?;
            let origin_count = self.count_sources(state.buffer_start, end)?;
            added_metadata = add_storage(
                added_metadata,
                transition_metadata_bytes(
                    &self.context,
                    origin_count,
                    CANDIDATE_ASSUMPTION,
                    SHA256_HEX_BYTES,
                    self.limits.max_report_bytes,
                )?,
                self.limits.max_report_bytes,
            )?;
        }
        let retained_after = add_storage(
            self.retained_bytes,
            added_metadata,
            self.limits.max_report_bytes,
        )?;
        self.check_retained_budget(retained_after)?;
        self.transitions
            .try_reserve(transition_count)
            .map_err(|_| ProtocolError::AllocationFailed)?;
        let mut tails = Vec::new();
        tails
            .try_reserve_exact(transition_count)
            .map_err(|_| ProtocolError::AllocationFailed)?;
        for index in 0..self.candidates.len() {
            let Some(state) = self.candidates.get(index) else {
                continue;
            };
            if state.active && !state.buffer.is_empty() {
                let start = state.buffer_start;
                let end = start
                    .checked_add(state.buffer.len())
                    .ok_or(ProtocolError::StreamOffsetOverflow)?;
                tails.push(self.build_transition(
                    index,
                    StreamTransitionState::UnresolvedTail,
                    start,
                    end,
                    Some(&state.buffer),
                )?);
            }
        }
        self.transitions.extend(tails);
        self.retained_bytes = retained_after;
        self.finalized = true;
        Ok(())
    }

    /// Consume the parser into a complete extraction report
    ///
    /// # Errors
    /// Returns an error when an incomplete tail cannot be represented
    pub fn into_report(mut self) -> Result<StreamExtractionReport, ProtocolError> {
        self.finalize()?;
        let partial = self.omitted_candidates != 0
            || self.transitions.iter().any(|transition| {
                matches!(
                    transition.state,
                    StreamTransitionState::SequenceGap
                        | StreamTransitionState::UnresolvedTail
                        | StreamTransitionState::InvalidCandidate
                        | StreamTransitionState::ResourceOmitted
                )
            });
        Ok(StreamExtractionReport {
            context: self.context,
            generation_ambiguous: self.ambiguity.generation,
            sequence_ambiguous: self.ambiguity.sequence,
            messages: self.messages,
            transitions: self.transitions,
            input_bytes: self.total_input_bytes,
            omitted_candidates: self.omitted_candidates,
            partial,
        })
    }
}

pub fn validate_stream_framings(
    framings: &[FramingKind],
    limits: ProtocolLimits,
) -> Result<(), ProtocolError> {
    if framings.is_empty() {
        return Err(ProtocolError::NoFramingCandidates);
    }
    if framings.len() > limits.max_candidates {
        return Err(ProtocolError::TooManyCandidates {
            count: framings.len(),
            maximum: limits.max_candidates,
        });
    }
    let mut seen = HashSet::new();
    seen.try_reserve(framings.len())
        .map_err(|_| ProtocolError::AllocationFailed)?;
    for framing in framings {
        if invalid_framing(framing, limits.max_message_bytes) || !seen.insert(framing) {
            return Err(ProtocolError::InvalidFramingCandidate);
        }
    }
    Ok(())
}

const fn invalid_framing(framing: &FramingKind, max_message_bytes: usize) -> bool {
    match framing {
        FramingKind::Delimiter { .. } => false,
        FramingKind::FixedSize { bytes } => *bytes == 0 || *bytes > max_message_bytes,
        FramingKind::LengthPrefix { offset, width, .. } => {
            !matches!(width, 1 | 2 | 4 | 8)
                || offset.checked_add(*width).is_none()
                || offset.saturating_add(*width) > max_message_bytes
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/protocol/stream/allocation.rs"]
mod allocation_tests;

#[cfg(test)]
#[path = "../../../tests/protocol/stream/parser_unit.rs"]
mod b7_tests;
