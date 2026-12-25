use super::super::super::discovery::{RecordDiscoveryError, RecordSchemaDiscoverySpace};
use super::super::super::{
    ByteField, IntegerField, RecordError, RecordLengthMeaning, RecordWorkBudget,
};
use std::collections::HashSet;
use std::hash::Hash;

pub(super) struct CandidateGeneration {
    pub(super) candidate_space: Option<RecordSchemaDiscoverySpace>,
    pub(super) priority_data_offsets: Vec<usize>,
    pub(super) supported_pairs: Vec<SupportedPair>,
    pub(super) supported_lengths: Vec<SupportedLength>,
    pub(super) compatible_pair_summaries: Vec<CompatiblePairSummary>,
    pub(super) candidate_combinations: Option<usize>,
    pub(super) examined_field_checks: usize,
    pub(super) omitted_field_checks: usize,
    pub(super) examined_pair_checks: usize,
    pub(super) omitted_pair_checks: usize,
    pub(super) examined_length_checks: usize,
    pub(super) omitted_length_checks: usize,
    pub(super) omitted_record_views: usize,
    pub(super) record_ranges: Vec<RecordRange>,
    pub(super) omitted_schema_combinations: Option<usize>,
    pub(super) search_exhaustive_within_plan: bool,
    pub(super) work_limit_reached: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct SupportedPair {
    pub(super) identifier: ByteField,
    pub(super) sequence: IntegerField,
    pub(super) evidence: SequenceEvidence,
    // Repeated headers only pair with lengths learned from the same record views
    pub(super) layout_group: Option<usize>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct SequenceEvidence {
    pub(super) capture_order_violations: usize,
    pub(super) ordinal_span_holes: u128,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct SupportedLength {
    pub(super) field: IntegerField,
    pub(super) data_offset: usize,
    pub(super) meaning: RecordLengthMeaning,
    // None is the established fixed-layout path; repeated layouts carry their view group
    pub(super) layout_group: Option<usize>,
}

#[derive(Clone, Copy)]
pub(super) struct CompatiblePairSummary {
    pub(super) count: usize,
    pub(super) first_pair_index: Option<usize>,
}

pub(super) struct PairFields {
    pub(super) identifiers: Vec<ByteField>,
    pub(super) sequences: Vec<IntegerField>,
    pub(super) supported: Vec<SupportedPair>,
    pub(super) examined_checks: usize,
    pub(super) omitted_checks: usize,
    pub(super) work_limit_reached: bool,
}

#[derive(Default)]
pub(super) struct PairCheckProgress {
    pub(super) examined_checks: usize,
    pub(super) omitted_checks: usize,
    pub(super) work_limit_reached: bool,
}

#[derive(Default)]
pub(super) struct SupportedPairCollection {
    identifiers: Vec<ByteField>,
    sequences: Vec<IntegerField>,
    supported: Vec<SupportedPair>,
    seen_identifiers: HashSet<ByteField>,
    seen_sequences: HashSet<IntegerField>,
}

impl SupportedPairCollection {
    pub(super) fn retain(
        &mut self,
        identifier: ByteField,
        sequence: IntegerField,
        evidence: SequenceEvidence,
        layout_group: Option<usize>,
    ) -> Result<(), RecordDiscoveryError> {
        push_unique(
            &mut self.identifiers,
            &mut self.seen_identifiers,
            identifier,
        )?;
        push_unique(&mut self.sequences, &mut self.seen_sequences, sequence)?;
        // Unique input dimensions and one visit per index pair make each relation tuple unique
        push(
            &mut self.supported,
            SupportedPair {
                identifier,
                sequence,
                evidence,
                layout_group,
            },
        )
    }

    pub(super) fn into_pair_fields(
        self,
        examined_checks: usize,
        omitted_checks: usize,
        work_limit_reached: bool,
    ) -> PairFields {
        PairFields {
            identifiers: self.identifiers,
            sequences: self.sequences,
            supported: self.supported,
            examined_checks,
            omitted_checks,
            work_limit_reached,
        }
    }
}

#[derive(Default)]
pub(super) struct LengthFields {
    pub(super) fields: Vec<IntegerField>,
    pub(super) data_offsets: Vec<usize>,
    pub(super) meanings: Vec<RecordLengthMeaning>,
    pub(super) supported: Vec<SupportedLength>,
    pub(super) record_ranges: Vec<RecordRange>,
    pub(super) view_groups: Vec<RepeatedViewGroup>,
    pub(super) group_view_count: usize,
    pub(super) has_repeated_boundaries: bool,
    pub(super) omitted_record_views: usize,
    pub(super) examined_checks: usize,
    pub(super) omitted_checks: usize,
    pub(super) work_limit_reached: bool,
}

pub(super) struct RepeatedViewGroup {
    pub(super) ranges: Vec<RecordRange>,
}

#[derive(Default)]
pub(super) struct LengthFieldMembership {
    fields: HashSet<IntegerField>,
    data_offsets: HashSet<usize>,
    meanings: HashSet<RecordLengthMeaning>,
}

impl LengthFields {
    pub(super) fn retain_layout(
        &mut self,
        seen: &mut LengthFieldMembership,
        layout: SupportedLength,
    ) -> Result<(), RecordDiscoveryError> {
        push_unique(&mut self.fields, &mut seen.fields, layout.field)?;
        push_unique(
            &mut self.data_offsets,
            &mut seen.data_offsets,
            layout.data_offset,
        )?;
        push_unique(&mut self.meanings, &mut seen.meanings, layout.meaning)?;
        // Both strategies visit each field, boundary, and meaning combination once
        push(&mut self.supported, layout)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct RecordRange {
    pub(super) message_index: usize,
    pub(super) start: usize,
    pub(super) end: usize,
}

pub(super) struct FieldDomains {
    pub(super) maximum_offset: usize,
    pub(super) identifiers: Vec<ByteField>,
    pub(super) integer_shapes: Vec<IntegerField>,
    pub(super) examined_byte_checks: usize,
    pub(super) omitted_byte_checks: usize,
    pub(super) examined_integer_checks: usize,
    pub(super) omitted_integer_checks: usize,
    pub(super) work_limit_reached: bool,
}

pub(super) fn empty_length_fields() -> LengthFields {
    LengthFields::default()
}

pub(super) const fn empty_pair_fields(total_checks: usize) -> PairFields {
    PairFields {
        identifiers: Vec::new(),
        sequences: Vec::new(),
        supported: Vec::new(),
        examined_checks: 0,
        omitted_checks: total_checks,
        work_limit_reached: false,
    }
}

pub(super) fn try_charge_work(work: &mut Option<&mut RecordWorkBudget>, amount: usize) -> bool {
    work.as_deref_mut()
        .is_none_or(|budget| budget.try_charge(amount))
}

pub(super) fn charge_proposal_work(
    work: &mut Option<&mut RecordWorkBudget>,
    amount: usize,
) -> Result<(), RecordDiscoveryError> {
    if let Some(work) = work.as_deref_mut() {
        work.charge(amount)
            .map_err(RecordDiscoveryError::RecordOperation)?;
    }
    Ok(())
}

pub(super) fn push<T>(values: &mut Vec<T>, value: T) -> Result<(), RecordDiscoveryError> {
    values.try_reserve(1).map_err(|_| allocation_error())?;
    values.push(value);
    Ok(())
}

pub(super) fn push_unique<T: Copy + Eq + Hash>(
    values: &mut Vec<T>,
    seen: &mut HashSet<T>,
    value: T,
) -> Result<(), RecordDiscoveryError> {
    if seen.contains(&value) {
        return Ok(());
    }
    seen.try_reserve(1).map_err(|_| allocation_error())?;
    values.try_reserve(1).map_err(|_| allocation_error())?;
    seen.insert(value);
    values.push(value);
    Ok(())
}

pub(super) const fn allocation_error() -> RecordDiscoveryError {
    RecordDiscoveryError::RecordOperation(RecordError::AllocationFailed)
}
