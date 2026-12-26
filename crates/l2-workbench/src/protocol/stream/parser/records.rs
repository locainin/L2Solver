use super::super::model::{
    CANDIDATE_ASSUMPTION, MessageRecord, StreamMessageParser, StreamTransition,
    StreamTransitionState,
};
use super::super::planning::CandidatePlan;
use super::super::report_budget::add_storage;
use crate::protocol::report_size::{message_metadata_bytes, transition_metadata_bytes};
use crate::protocol::{ByteRange, ProtocolError};

impl StreamMessageParser {
    pub(super) fn apply_candidate_plan(
        &mut self,
        bytes: &[u8],
        plan: CandidatePlan,
    ) -> Result<(), ProtocolError> {
        let chunk_start = self
            .next_offset
            .checked_sub(bytes.len())
            .ok_or(ProtocolError::StreamOffsetOverflow)?;
        let state = self
            .candidates
            .get_mut(plan.candidate_index)
            .ok_or(ProtocolError::InvalidFramingCandidate)?;
        if state.buffer.is_empty() {
            state.buffer_start = chunk_start;
        }
        state.buffer.extend_from_slice(bytes);
        if state.buffer.len() != plan.combined_length {
            return Err(ProtocolError::InvalidParserState);
        }
        self.retained_bytes = self.retained_bytes.checked_add(bytes.len()).ok_or(
            ProtocolError::TotalBytesTooLarge {
                total: usize::MAX,
                maximum: self.limits.max_report_bytes,
            },
        )?;
        let mut consumed = 0;
        for frame_end in plan.frame_ends {
            self.record_message(plan.candidate_index, consumed, frame_end)?;
            consumed = frame_end;
        }
        if consumed != plan.consumed {
            return Err(ProtocolError::InvalidParserState);
        }
        if let Some(scanned_to) = plan.scanned_to {
            let scanned_before_compaction = scanned_to
                .checked_add(consumed)
                .ok_or(ProtocolError::StreamOffsetOverflow)?;
            let state = self
                .candidates
                .get_mut(plan.candidate_index)
                .ok_or(ProtocolError::InvalidFramingCandidate)?;
            state.delimiter_scanned_to = Some(scanned_before_compaction);
        }
        self.compact_candidate(plan.candidate_index, consumed)?;
        if let Some(reason) = plan.terminal {
            let omitted_after = if reason == StreamTransitionState::ResourceOmitted {
                Some(self.omitted_candidates.checked_add(1).ok_or(
                    ProtocolError::TotalBytesTooLarge {
                        total: usize::MAX,
                        maximum: self.limits.max_report_bytes,
                    },
                )?)
            } else {
                None
            };
            self.stop_candidate(plan.candidate_index, reason)?;
            if let Some(omitted) = omitted_after {
                self.omitted_candidates = omitted;
            }
        } else if let Some(state) = self.candidates.get_mut(plan.candidate_index) {
            state.delimiter_scanned_to = plan.scanned_to;
        } else {
            return Err(ProtocolError::InvalidFramingCandidate);
        }
        Ok(())
    }

    fn record_message(
        &mut self,
        index: usize,
        consumed: usize,
        frame_end: usize,
    ) -> Result<(), ProtocolError> {
        let (message, transition) = self.build_message_records(index, consumed, frame_end)?;
        let metadata = add_storage(
            message_metadata_bytes(
                &message.context,
                message.origins.len(),
                &message.assumption,
                message.sha256.len(),
                self.limits.max_report_bytes,
            )?,
            transition_metadata_bytes(
                &transition.context,
                transition.origins.len(),
                &transition.assumption,
                transition.evidence_sha256.as_ref().map_or(0, String::len),
                self.limits.max_report_bytes,
            )?,
            self.limits.max_report_bytes,
        )?;
        let retained_after =
            self.retained_bytes
                .checked_add(metadata)
                .ok_or(ProtocolError::TotalBytesTooLarge {
                    total: usize::MAX,
                    maximum: self.limits.max_report_bytes,
                })?;
        self.messages
            .try_reserve(1)
            .map_err(|_| ProtocolError::AllocationFailed)?;
        self.transitions
            .try_reserve(1)
            .map_err(|_| ProtocolError::AllocationFailed)?;
        self.transitions.push(transition);
        self.messages.push(message);
        self.retained_bytes = retained_after;
        Ok(())
    }

    fn build_message_records(
        &self,
        index: usize,
        consumed: usize,
        frame_end: usize,
    ) -> Result<(MessageRecord, StreamTransition), ProtocolError> {
        let state = self
            .candidates
            .get(index)
            .ok_or(ProtocolError::InvalidFramingCandidate)?;
        let start = state
            .buffer_start
            .checked_add(consumed)
            .ok_or(ProtocolError::StreamOffsetOverflow)?;
        let end = state
            .buffer_start
            .checked_add(frame_end)
            .ok_or(ProtocolError::StreamOffsetOverflow)?;
        let source = state
            .buffer
            .get(consumed..frame_end)
            .ok_or(ProtocolError::InvalidFramingCandidate)?;
        let mut bytes = Vec::new();
        #[cfg(test)]
        super::allocation_tests::check_message_reservation()?;
        bytes
            .try_reserve_exact(source.len())
            .map_err(|_| ProtocolError::AllocationFailed)?;
        bytes.extend_from_slice(source);
        let origins = self.map_sources(start, end)?;
        let framing = self
            .candidates
            .get(index)
            .ok_or(ProtocolError::InvalidFramingCandidate)?
            .framing
            .clone();
        let sha256 = crate::sha256(&bytes);
        let range = ByteRange { start, end };
        let message = MessageRecord {
            context: self.context.clone(),
            framing_index: index,
            framing: framing.clone(),
            generation_ambiguous: self.ambiguity.generation,
            sequence_ambiguous: self.ambiguity.sequence,
            stream_range: range,
            bytes,
            sha256: sha256.clone(),
            origins: origins.clone(),
            role: None,
            assumption: CANDIDATE_ASSUMPTION.to_owned(),
        };
        let transition = StreamTransition {
            context: self.context.clone(),
            framing_index: index,
            framing,
            generation_ambiguous: self.ambiguity.generation,
            sequence_ambiguous: self.ambiguity.sequence,
            state: StreamTransitionState::MessageBoundary,
            stream_range: range,
            evidence_sha256: Some(sha256),
            origins,
            role: None,
            assumption: CANDIDATE_ASSUMPTION.to_owned(),
        };
        Ok((message, transition))
    }

    fn compact_candidate(&mut self, index: usize, consumed: usize) -> Result<(), ProtocolError> {
        if consumed == 0 {
            return Ok(());
        }
        let state = self
            .candidates
            .get_mut(index)
            .ok_or(ProtocolError::InvalidFramingCandidate)?;
        if let Some(scanned_to) = &mut state.delimiter_scanned_to {
            *scanned_to = scanned_to
                .checked_sub(consumed)
                .ok_or(ProtocolError::InvalidParserState)?;
        }
        state.buffer.drain(..consumed);
        state.buffer_start = state
            .buffer_start
            .checked_add(consumed)
            .ok_or(ProtocolError::StreamOffsetOverflow)?;
        Ok(())
    }

    fn stop_candidate(
        &mut self,
        index: usize,
        reason: StreamTransitionState,
    ) -> Result<(), ProtocolError> {
        let transition = {
            let state = self
                .candidates
                .get(index)
                .ok_or(ProtocolError::InvalidFramingCandidate)?;
            let end = state
                .buffer_start
                .checked_add(state.buffer.len())
                .ok_or(ProtocolError::StreamOffsetOverflow)?;
            self.build_transition(index, reason, state.buffer_start, end, Some(&state.buffer))?
        };
        // Release the terminated candidate's buffered bytes before recording its terminal transition
        let released = {
            let state = self
                .candidates
                .get_mut(index)
                .ok_or(ProtocolError::InvalidFramingCandidate)?;
            let released = state.buffer.len();
            state.buffer = Vec::new();
            state.delimiter_scanned_to = state.delimiter_scanned_to.map(|_| 0);
            state.active = false;
            released
        };
        self.retained_bytes = self
            .retained_bytes
            .checked_sub(released)
            .ok_or(ProtocolError::InvalidParserState)?;
        self.add_transition_record(transition)?;
        Ok(())
    }

    pub(in crate::protocol::stream) fn build_transition(
        &self,
        index: usize,
        state: StreamTransitionState,
        start: usize,
        end: usize,
        bytes: Option<&[u8]>,
    ) -> Result<StreamTransition, ProtocolError> {
        let candidate = self
            .candidates
            .get(index)
            .ok_or(ProtocolError::InvalidFramingCandidate)?;
        let (evidence_sha256, origins) = match bytes {
            Some(bytes) => (Some(crate::sha256(bytes)), self.map_sources(start, end)?),
            None => (None, Vec::new()),
        };
        Ok(StreamTransition {
            context: self.context.clone(),
            framing_index: index,
            framing: candidate.framing.clone(),
            generation_ambiguous: self.ambiguity.generation,
            sequence_ambiguous: self.ambiguity.sequence,
            state,
            stream_range: ByteRange { start, end },
            evidence_sha256,
            origins,
            role: None,
            assumption: CANDIDATE_ASSUMPTION.to_owned(),
        })
    }

    fn add_transition_record(&mut self, transition: StreamTransition) -> Result<(), ProtocolError> {
        let metadata = transition_metadata_bytes(
            &transition.context,
            transition.origins.len(),
            &transition.assumption,
            transition.evidence_sha256.as_ref().map_or(0, String::len),
            self.limits.max_report_bytes,
        )?;
        let retained_after =
            self.retained_bytes
                .checked_add(metadata)
                .ok_or(ProtocolError::TotalBytesTooLarge {
                    total: usize::MAX,
                    maximum: self.limits.max_report_bytes,
                })?;
        self.transitions
            .try_reserve(1)
            .map_err(|_| ProtocolError::AllocationFailed)?;
        self.transitions.push(transition);
        self.retained_bytes = retained_after;
        Ok(())
    }
}
