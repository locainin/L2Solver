use super::super::super::discovery::{RecordDiscoveryError, RecordSchemaDiscoverySpace};
use super::super::super::{
    ByteField, IntegerField, RecordCount, RecordInput, RecordSchema, RecordWorkBudget,
};
use super::super::model::{RecordSchemaProposalLimits, default_sequence_base};
use super::fields::{candidate_field_domains, length_candidates, varying_sequence_fields};
use super::pairs::sequence_group_candidates;
use super::types::{
    CandidateGeneration, CompatiblePairSummary, FieldDomains, LengthFields, PairFields,
    SupportedLength, SupportedPair, SupportedPairCollection, allocation_error,
    charge_proposal_work, empty_length_fields, try_charge_work,
};
use std::cmp::Reverse;
use std::collections::BinaryHeap;

impl CandidateGeneration {
    pub(super) fn schemas<'a>(
        &'a self,
        space: &'a RecordSchemaDiscoverySpace,
    ) -> SupportedSchemaIter<'a> {
        SupportedSchemaIter {
            space,
            priority_data_offsets: &self.priority_data_offsets,
            pairs: &self.supported_pairs,
            lengths: &self.supported_lengths,
            pair_summaries: &self.compatible_pair_summaries,
            rows: BinaryHeap::new(),
            initialized: false,
        }
    }
}

pub(super) struct SupportedSchemaIter<'a> {
    space: &'a RecordSchemaDiscoverySpace,
    priority_data_offsets: &'a [usize],
    pairs: &'a [SupportedPair],
    lengths: &'a [SupportedLength],
    pair_summaries: &'a [CompatiblePairSummary],
    rows: BinaryHeap<Reverse<(usize, usize, usize, usize)>>,
    initialized: bool,
}

impl SupportedSchemaIter<'_> {
    fn push_row(
        &mut self,
        length_index: usize,
        pair_index: usize,
        data_offset: usize,
        work: &mut Option<&mut RecordWorkBudget>,
    ) -> Result<(), RecordDiscoveryError> {
        charge_proposal_work(
            work,
            std::mem::size_of::<Reverse<(usize, usize, usize, usize)>>(),
        )?;
        self.rows.push(Reverse((
            usize::from(
                self.priority_data_offsets
                    .binary_search(&data_offset)
                    .is_err(),
            ),
            length_index
                .checked_add(pair_index)
                .ok_or(RecordDiscoveryError::InvalidLimits)?,
            length_index,
            pair_index,
        )));
        Ok(())
    }

    pub(super) fn try_next(
        &mut self,
        work: &mut Option<&mut RecordWorkBudget>,
    ) -> Result<Option<RecordSchema>, RecordDiscoveryError> {
        if !self.initialized {
            self.initialize(work)?;
        }
        let Some(Reverse((_, _, length_index, pair_index))) = self.rows.peek().copied() else {
            return Ok(None);
        };
        charge_proposal_work(
            work,
            std::mem::size_of::<Reverse<(usize, usize, usize, usize)>>(),
        )?;
        let _ = self.rows.pop();
        let pair = self
            .pairs
            .get(pair_index)
            .ok_or(RecordDiscoveryError::InvalidLimits)?;
        let length = self
            .lengths
            .get(length_index)
            .ok_or(RecordDiscoveryError::InvalidLimits)?;
        let next_start = pair_index
            .checked_add(1)
            .ok_or(RecordDiscoveryError::InvalidLimits)?;
        if let Some(next_pair_index) = first_compatible_pair(self.pairs, length, next_start, work)?
        {
            self.push_row(length_index, next_pair_index, length.data_offset, work)?;
        }
        Ok(Some(RecordSchema {
            records_offset: *self
                .space
                .records_offsets
                .first()
                .ok_or(RecordDiscoveryError::InvalidLimits)?,
            count: *self
                .space
                .counts
                .first()
                .ok_or(RecordDiscoveryError::InvalidLimits)?,
            identifier: pair.identifier,
            sequence: pair.sequence,
            length: length.field,
            data_offset: length.data_offset,
            length_meaning: length.meaning,
            sequence_base: self.space.sequence_base,
            terminal_sequence: None,
        }))
    }

    fn initialize(
        &mut self,
        work: &mut Option<&mut RecordWorkBudget>,
    ) -> Result<(), RecordDiscoveryError> {
        let row_storage = self
            .lengths
            .len()
            .checked_mul(std::mem::size_of::<Reverse<(usize, usize, usize, usize)>>())
            .ok_or(RecordDiscoveryError::InvalidLimits)?;
        charge_proposal_work(work, row_storage)?;
        self.rows
            .try_reserve_exact(self.lengths.len())
            .map_err(|_| allocation_error())?;
        for (length_index, summary) in self.pair_summaries.iter().enumerate() {
            if summary.count == 0 {
                continue;
            }
            let pair_index = summary
                .first_pair_index
                .ok_or(RecordDiscoveryError::InvalidLimits)?;
            let length = self
                .lengths
                .get(length_index)
                .ok_or(RecordDiscoveryError::InvalidLimits)?;
            self.push_row(length_index, pair_index, length.data_offset, work)?;
        }
        self.initialized = true;
        Ok(())
    }
}

fn supported_pair_order(pair: &SupportedPair, prioritize_evidence: bool) -> SupportedPairOrder {
    let identifier_end = pair.identifier.offset.saturating_add(pair.identifier.width);
    let sequence_end = pair.sequence.offset.saturating_add(pair.sequence.width);
    let field_gap = if identifier_end <= pair.sequence.offset {
        pair.sequence.offset - identifier_end
    } else {
        pair.identifier.offset.saturating_sub(sequence_end)
    };
    let span_start = pair.identifier.offset.min(pair.sequence.offset);
    let span_end = identifier_end.max(sequence_end);
    let (priority_ordinal_span_holes, priority_capture_order_violations) = if prioritize_evidence {
        (
            pair.evidence.ordinal_span_holes,
            pair.evidence.capture_order_violations,
        )
    } else {
        (0, 0)
    };
    let (fallback_capture_order_violations, fallback_ordinal_span_holes) = if prioritize_evidence {
        (0, 0)
    } else {
        (
            pair.evidence.capture_order_violations,
            pair.evidence.ordinal_span_holes,
        )
    };
    SupportedPairOrder {
        layout_group: pair.layout_group,
        priority_ordinal_span_holes,
        priority_capture_order_violations,
        field_gap,
        span_length: span_end.saturating_sub(span_start),
        field_width_sum: pair.identifier.width.saturating_add(pair.sequence.width),
        fallback_capture_order_violations,
        fallback_ordinal_span_holes,
        maximum_field_end: identifier_end.max(sequence_end),
        offset_sum: pair.identifier.offset.saturating_add(pair.sequence.offset),
        identifier: pair.identifier,
        sequence: pair.sequence,
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct SupportedPairOrder {
    layout_group: Option<usize>,
    priority_ordinal_span_holes: u128,
    priority_capture_order_violations: usize,
    field_gap: usize,
    span_length: usize,
    field_width_sum: usize,
    fallback_capture_order_violations: usize,
    fallback_ordinal_span_holes: u128,
    maximum_field_end: usize,
    offset_sum: usize,
    identifier: ByteField,
    sequence: IntegerField,
}

fn first_compatible_pair(
    pairs: &[SupportedPair],
    length: &SupportedLength,
    start: usize,
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<Option<usize>, RecordDiscoveryError> {
    for (index, pair) in pairs.iter().enumerate().skip(start) {
        charge_proposal_work(work, std::mem::size_of::<SupportedPair>())?;
        if pair.layout_group == length.layout_group
            && pair_fits_before_data(pair, length.data_offset)
        {
            return Ok(Some(index));
        }
    }
    Ok(None)
}

fn pair_fits_before_data(pair: &SupportedPair, data_offset: usize) -> bool {
    pair.identifier
        .offset
        .checked_add(pair.identifier.width)
        .is_some_and(|end| end <= data_offset)
        && pair
            .sequence
            .offset
            .checked_add(pair.sequence.width)
            .is_some_and(|end| end <= data_offset)
}

fn compatible_pair_counts(
    pairs: &[SupportedPair],
    lengths: &[SupportedLength],
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<Option<(Vec<CompatiblePairSummary>, usize)>, RecordDiscoveryError> {
    if pairs.is_empty() || lengths.is_empty() {
        return Ok(Some((Vec::new(), 0)));
    }
    let summary_bytes = lengths
        .len()
        .checked_mul(std::mem::size_of::<CompatiblePairSummary>())
        .ok_or(RecordDiscoveryError::InvalidLimits)?;
    if !try_charge_work(work, summary_bytes) {
        return Ok(None);
    }
    let mut summaries = Vec::new();
    summaries
        .try_reserve_exact(lengths.len())
        .map_err(|_| allocation_error())?;
    let mut candidate_count = 0_usize;
    for length in lengths {
        let mut summary = CompatiblePairSummary {
            count: 0,
            first_pair_index: None,
        };
        for (pair_index, pair) in pairs.iter().enumerate() {
            if !try_charge_work(work, std::mem::size_of::<SupportedPair>()) {
                return Ok(None);
            }
            if pair.layout_group == length.layout_group
                && pair_fits_before_data(pair, length.data_offset)
            {
                summary.count = summary
                    .count
                    .checked_add(1)
                    .ok_or(RecordDiscoveryError::InvalidLimits)?;
                summary.first_pair_index.get_or_insert(pair_index);
            }
        }
        candidate_count = candidate_count
            .checked_add(summary.count)
            .ok_or(RecordDiscoveryError::InvalidLimits)?;
        summaries.push(summary);
    }
    Ok(Some((summaries, candidate_count)))
}

pub(super) fn generate_candidates(
    training_messages: &[&[u8]],
    training_inputs: &[&RecordInput<'_>],
    limits: RecordSchemaProposalLimits,
    training_data_offsets: &[usize],
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<CandidateGeneration, RecordDiscoveryError> {
    let fields = candidate_field_domains(training_messages, limits, work)?;
    let priority_data_offsets =
        normalized_training_data_offsets(training_data_offsets, fields.maximum_offset)?;
    let (sequence_fields, sequence_work_limit) =
        varying_sequence_fields(training_messages, &fields.integer_shapes, work)?;
    let mut supported_pairs = SupportedPairCollection::default();
    let pair_progress = sequence_group_candidates(
        training_messages,
        &fields.identifiers,
        &sequence_fields,
        limits.max_pair_checks,
        None,
        &mut supported_pairs,
        work,
    )?;
    let mut pair_fields = supported_pairs.into_pair_fields(
        pair_progress.examined_checks,
        pair_progress.omitted_checks,
        pair_progress.work_limit_reached,
    );
    pair_fields.work_limit_reached |= sequence_work_limit;
    // The fixed-layout path avoids length work when semantic fields cannot form a schema
    let length_fields = if pair_fields.supported.is_empty() {
        empty_length_fields()
    } else {
        length_candidates(
            training_messages,
            training_inputs,
            &fields.integer_shapes,
            fields.maximum_offset,
            limits.max_length_checks,
            &priority_data_offsets,
            work,
        )?
    };
    finish_candidate_generation(
        &fields,
        pair_fields,
        length_fields,
        limits,
        priority_data_offsets,
        work,
    )
}

fn normalized_training_data_offsets(
    offsets: &[usize],
    maximum_offset: usize,
) -> Result<Vec<usize>, RecordDiscoveryError> {
    let mut normalized = Vec::new();
    normalized
        .try_reserve_exact(offsets.len())
        .map_err(|_| allocation_error())?;
    normalized.extend(
        offsets
            .iter()
            .copied()
            .filter(|offset| *offset <= maximum_offset),
    );
    normalized.sort_unstable();
    normalized.dedup();
    Ok(normalized)
}

pub(super) fn finish_candidate_generation(
    fields: &FieldDomains,
    mut pair_fields: PairFields,
    mut length_fields: LengthFields,
    limits: RecordSchemaProposalLimits,
    priority_data_offsets: Vec<usize>,
    work: &mut Option<&mut RecordWorkBudget>,
) -> Result<CandidateGeneration, RecordDiscoveryError> {
    let omitted_pair_checks = pair_fields.omitted_checks;
    let omitted_length_checks = length_fields.omitted_checks;
    let omitted_record_views = length_fields.omitted_record_views;
    let examined_pair_checks = pair_fields.examined_checks;
    let examined_length_checks = length_fields.examined_checks;
    let mut work_limit_reached = fields.work_limit_reached
        || pair_fields.work_limit_reached
        || length_fields.work_limit_reached;
    let record_ranges = std::mem::take(&mut length_fields.record_ranges);
    // Source framing lets training evidence rank before compactness without changing default search
    let prioritize_evidence = !priority_data_offsets.is_empty();
    pair_fields
        .supported
        .sort_unstable_by_key(|pair| supported_pair_order(pair, prioritize_evidence));
    let compatible_pairs =
        compatible_pair_counts(&pair_fields.supported, &length_fields.supported, work)?;
    if compatible_pairs.is_none() {
        work_limit_reached = true;
    }
    let (compatible_pair_summaries, candidate_combinations) = compatible_pairs.map_or_else(
        || (Vec::new(), None),
        |(summaries, total)| (summaries, Some(total)),
    );
    let supported_pairs = std::mem::take(&mut pair_fields.supported);
    let supported_lengths = std::mem::take(&mut length_fields.supported);
    let candidate_space = if work_limit_reached && candidate_combinations.is_none() {
        None
    } else {
        candidate_space(pair_fields, length_fields)
    };
    let omitted_schema_combinations =
        candidate_combinations.map(|count| count.saturating_sub(limits.discovery.max_candidates));
    let omitted_field_checks = fields
        .omitted_byte_checks
        .checked_add(fields.omitted_integer_checks)
        .ok_or(RecordDiscoveryError::InvalidLimits)?;
    let search_exhaustive_within_plan = !work_limit_reached
        && omitted_field_checks == 0
        && omitted_pair_checks == 0
        && omitted_length_checks == 0
        && omitted_record_views == 0
        && omitted_schema_combinations == Some(0);
    Ok(CandidateGeneration {
        candidate_space,
        priority_data_offsets,
        supported_pairs,
        supported_lengths,
        compatible_pair_summaries,
        candidate_combinations,
        examined_field_checks: fields
            .examined_byte_checks
            .checked_add(fields.examined_integer_checks)
            .ok_or(RecordDiscoveryError::InvalidLimits)?,
        omitted_field_checks,
        examined_pair_checks,
        omitted_pair_checks,
        examined_length_checks,
        omitted_length_checks,
        omitted_record_views,
        record_ranges,
        omitted_schema_combinations,
        search_exhaustive_within_plan,
        work_limit_reached,
    })
}

fn candidate_space(
    pair_fields: PairFields,
    length_fields: LengthFields,
) -> Option<RecordSchemaDiscoverySpace> {
    if pair_fields.identifiers.is_empty()
        || pair_fields.sequences.is_empty()
        || length_fields.fields.is_empty()
        || length_fields.data_offsets.is_empty()
        || length_fields.meanings.is_empty()
    {
        return None;
    }
    Some(RecordSchemaDiscoverySpace {
        records_offsets: vec![0],
        counts: vec![RecordCount::UntilEnd],
        identifier_fields: pair_fields.identifiers,
        sequence_fields: pair_fields.sequences,
        length_fields: length_fields.fields,
        data_offsets: length_fields.data_offsets,
        length_meanings: length_fields.meanings,
        sequence_base: default_sequence_base(),
    })
}
