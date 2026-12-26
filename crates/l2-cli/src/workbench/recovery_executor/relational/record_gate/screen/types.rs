use super::super::super::super::RecoveryExecutionError;
use super::super::super::{DecodedFrameOutput, invalid_policy, reserve_exact};
use super::super::checkpoint::structural::StructuralWitness;
use super::super::header::HeaderSchemaModel;
use super::super::{StructuralAdmission, record_job_work};
use l2_workbench::{
    artifact::{ArtifactValidationFormat, ArtifactValidationPolicy},
    job::{Counter, Job, Phase},
    protocol::{
        MessageContext, RecordGroupReceipt, RecordInput, RecordLimits, RecordParseReport,
        RecordSchema, RecordSchemaProposalLimits, RecordSchemaStrategy,
    },
};
use serde_json::Value;

#[derive(Clone, Copy)]
pub(super) struct WorkLimitHit;

#[derive(Clone, Copy, Default)]
pub(in crate::workbench::recovery_executor::relational) struct SchemaCounters {
    pub(in crate::workbench::recovery_executor::relational::record_gate) exact_artifact_matches:
        usize,
    pub(in crate::workbench::recovery_executor::relational::record_gate) parser_omissions: usize,
    pub(in crate::workbench::recovery_executor::relational::record_gate) schemas_checked: usize,
    pub(in crate::workbench::recovery_executor::relational::record_gate) underdetermined_schemas:
        usize,
    pub(in crate::workbench::recovery_executor::relational::record_gate) variable_length_schemas:
        usize,
    pub(in crate::workbench::recovery_executor::relational::record_gate) coherent_sequence_schemas:
        usize,
    pub(in crate::workbench::recovery_executor::relational::record_gate) sequence_conflict_schemas:
        usize,
    pub(in crate::workbench::recovery_executor::relational::record_gate) surviving_schemas: usize,
}

macro_rules! combine_counters {
    ($left:expr, $right:expr, $op:ident) => {
        Self {
            exact_artifact_matches: $left
                .exact_artifact_matches
                .$op($right.exact_artifact_matches),
            parser_omissions: $left.parser_omissions.$op($right.parser_omissions),
            schemas_checked: $left.schemas_checked.$op($right.schemas_checked),
            underdetermined_schemas: $left
                .underdetermined_schemas
                .$op($right.underdetermined_schemas),
            variable_length_schemas: $left
                .variable_length_schemas
                .$op($right.variable_length_schemas),
            coherent_sequence_schemas: $left
                .coherent_sequence_schemas
                .$op($right.coherent_sequence_schemas),
            sequence_conflict_schemas: $left
                .sequence_conflict_schemas
                .$op($right.sequence_conflict_schemas),
            surviving_schemas: $left.surviving_schemas.$op($right.surviving_schemas),
        }
    };
}

impl SchemaCounters {
    pub(in crate::workbench::recovery_executor::relational::record_gate) const fn add(
        self,
        other: Self,
    ) -> Self {
        combine_counters!(self, other, saturating_add)
    }

    pub(super) const fn delta(self, before: Self) -> Self {
        combine_counters!(self, before, saturating_sub)
    }

    pub(super) const fn record_hypothesis(&mut self, result: &HypothesisEvaluation) {
        let e = &result.evidence;
        *self = self.add(Self {
            exact_artifact_matches: result.exact_artifact_matches,
            parser_omissions: result.parser_omissions,
            schemas_checked: e.was_parsed() as usize,
            underdetermined_schemas: e.is_underdetermined() as usize,
            variable_length_schemas: e.has_variable_length_relation() as usize,
            coherent_sequence_schemas: e.has_coherent_sequence_relation() as usize,
            sequence_conflict_schemas: e.has_sequence_conflict() as usize,
            surviving_schemas: e.is_supported() as usize,
        });
    }
}

#[derive(Default)]
pub(super) struct SchemaEvaluation {
    pub(super) used_work: usize,
    pub(super) counts: SchemaCounters,
    pub(super) work_limited: Option<WorkLimitHit>,
    pub(super) pending: bool,
    pub(super) uniform_structural_support: bool,
    pub(super) family_structural_support: bool,
    pub(super) accepted_schema: Option<AcceptedRecordSchema>,
    pub(super) structural_witnesses: Vec<StructuralWitness>,
    pub(super) alternatives: Vec<Value>,
}

#[derive(Default)]
pub(super) struct HypothesisEvaluation {
    pub(super) exact_artifact_matches: usize,
    pub(super) accepted_receipt: Option<RecordGroupReceipt>,
    pub(super) accepted_schema: Option<AcceptedRecordSchema>,
    pub(super) parser_omissions: usize,
    pub(super) evidence: HypothesisEvidence,
    pub(super) work_limited: bool,
    pub(super) pending: bool,
}

#[derive(Clone, Default)]
pub(in crate::workbench::recovery_executor::relational) struct SchemaAlternativeEvaluation {
    pub(in crate::workbench::recovery_executor::relational::record_gate) counts: SchemaCounters,
    pub(in crate::workbench::recovery_executor::relational::record_gate) work_bytes: usize,
    pub(in crate::workbench::recovery_executor::relational::record_gate) strict_survivors_seen:
        usize,
    pub(in crate::workbench::recovery_executor::relational::record_gate) exact_artifact_survivor_ordinal:
        Option<usize>,
    pub(in crate::workbench::recovery_executor::relational::record_gate) accepted_schema:
        Option<AcceptedRecordSchema>,
    pub(in crate::workbench::recovery_executor::relational::record_gate) structural_witness:
        Option<StructuralWitness>,
    pub(in crate::workbench::recovery_executor::relational::record_gate) work_limited: bool,
    pub(in crate::workbench::recovery_executor::relational::record_gate) survives: bool,
    pub(in crate::workbench::recovery_executor::relational::record_gate) pending: bool,
    pub(in crate::workbench::recovery_executor::relational::record_gate) header_models:
        Vec<HeaderSchemaModel>,
    pub(in crate::workbench::recovery_executor::relational::record_gate) header_model_bytes: usize,
    pub(in crate::workbench::recovery_executor::relational::record_gate) header_models_omitted:
        usize,
}

impl std::ops::Deref for SchemaAlternativeEvaluation {
    type Target = SchemaCounters;

    fn deref(&self) -> &Self::Target {
        &self.counts
    }
}

impl std::ops::DerefMut for SchemaAlternativeEvaluation {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.counts
    }
}

#[derive(Default)]
pub(in crate::workbench::recovery_executor::relational::record_gate) struct ObservedSchemaEvaluations
{
    pub(in crate::workbench::recovery_executor::relational::record_gate) fixed_layout:
        SchemaAlternativeEvaluation,
    pub(in crate::workbench::recovery_executor::relational::record_gate) repeated_boundaries:
        SchemaAlternativeEvaluation,
}

#[derive(Clone, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::workbench::recovery_executor::relational) struct AcceptedRecordSchema {
    pub(in crate::workbench::recovery_executor::relational) schema: RecordSchema,
    pub(in crate::workbench::recovery_executor::relational) strategy: RecordSchemaStrategy,
    /// Positions in the candidate's ordered `DecodedFrameOutput` slice
    pub(in crate::workbench::recovery_executor::relational) frame_indices: Vec<usize>,
    pub(in crate::workbench::recovery_executor::relational) frame_identities:
        Vec<AcceptedFrameIdentity>,
    /// The exact assembled group accepted by the artifact parser
    pub(in crate::workbench::recovery_executor::relational) artifact_receipt: RecordGroupReceipt,
    pub(in crate::workbench::recovery_executor::relational) artifact_format:
        ArtifactValidationFormat,
}

#[derive(Clone, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::workbench::recovery_executor::relational) struct AcceptedFrameIdentity {
    pub(in crate::workbench::recovery_executor::relational) frame_index: usize,
    pub(in crate::workbench::recovery_executor::relational) input_node_id: u64,
    pub(in crate::workbench::recovery_executor::relational) context: MessageContext,
    pub(in crate::workbench::recovery_executor::relational) session_order: u64,
    pub(in crate::workbench::recovery_executor::relational) stream_offset: usize,
    pub(in crate::workbench::recovery_executor::relational) frame_byte_length: usize,
    pub(in crate::workbench::recovery_executor::relational) frame_bytes_sha256: String,
}

#[derive(Clone, Copy)]
pub(in crate::workbench::recovery_executor::relational::record_gate) struct SchemaObserverOptions<
    'a,
> {
    pub(in crate::workbench::recovery_executor::relational::record_gate) frames:
        &'a [DecodedFrameOutput],
    pub(in crate::workbench::recovery_executor::relational::record_gate) parser_format:
        ArtifactValidationFormat,
    pub(in crate::workbench::recovery_executor::relational::record_gate) artifact_policy:
        ArtifactValidationPolicy,
    pub(in crate::workbench::recovery_executor::relational::record_gate) job: Option<&'a Job>,
    pub(in crate::workbench::recovery_executor::relational::record_gate) structural_admission:
        Option<StructuralAdmission<'a>>,
}

pub(in crate::workbench::recovery_executor::relational::record_gate) struct SurvivingSchemaInputs<
    'a,
> {
    pub(in crate::workbench::recovery_executor::relational::record_gate) selected_training_indices:
        &'a [usize],
    pub(in crate::workbench::recovery_executor::relational::record_gate) selected_heldout_indices:
        &'a [usize],
    pub(in crate::workbench::recovery_executor::relational::record_gate) all_training_indices:
        &'a [usize],
    pub(in crate::workbench::recovery_executor::relational::record_gate) all_heldout_indices:
        &'a [usize],
    pub(in crate::workbench::recovery_executor::relational::record_gate) training_reports:
        &'a [RecordParseReport],
    pub(in crate::workbench::recovery_executor::relational::record_gate) heldout_reports:
        &'a [RecordParseReport],
}

pub(in crate::workbench::recovery_executor::relational::record_gate) struct SchemaScreenContext<'a>
{
    pub(in crate::workbench::recovery_executor::relational::record_gate) frames:
        &'a [DecodedFrameOutput],
    pub(in crate::workbench::recovery_executor::relational::record_gate) inputs:
        &'a [RecordInput<'a>],
    pub(in crate::workbench::recovery_executor::relational::record_gate) frame_indices:
        &'a [usize],
    pub(in crate::workbench::recovery_executor::relational::record_gate) limits:
        RecordSchemaProposalLimits,
    pub(in crate::workbench::recovery_executor::relational::record_gate) parser_format:
        ArtifactValidationFormat,
    pub(in crate::workbench::recovery_executor::relational::record_gate) artifact_policy:
        ArtifactValidationPolicy,
    pub(in crate::workbench::recovery_executor::relational::record_gate) work_limit: usize,
    pub(in crate::workbench::recovery_executor::relational::record_gate) job: Option<&'a Job>,
    pub(in crate::workbench::recovery_executor::relational::record_gate) structural_admission:
        Option<StructuralAdmission<'a>>,
    pub(in crate::workbench::recovery_executor::relational::record_gate) full_input_bytes: usize,
}

#[derive(Default)]
pub(super) enum HypothesisEvidence {
    #[default]
    NotParsed,
    ParserOnly,
    VariableLength,
    VariableLengthWithSequenceConflict,
    CoherentSequence,
    SequenceConflict,
    ArtifactValidated,
}

impl HypothesisEvidence {
    pub(super) const fn was_parsed(&self) -> bool {
        !matches!(self, Self::NotParsed)
    }

    pub(super) const fn is_supported(&self) -> bool {
        matches!(
            self,
            Self::VariableLength
                | Self::VariableLengthWithSequenceConflict
                | Self::CoherentSequence
                | Self::ArtifactValidated
        )
    }

    pub(super) const fn is_underdetermined(&self) -> bool {
        matches!(self, Self::ParserOnly | Self::SequenceConflict)
    }

    pub(super) const fn has_variable_length_relation(&self) -> bool {
        matches!(
            self,
            Self::VariableLength | Self::VariableLengthWithSequenceConflict
        )
    }

    pub(super) const fn has_coherent_sequence_relation(&self) -> bool {
        matches!(self, Self::CoherentSequence)
    }

    pub(super) const fn has_sequence_conflict(&self) -> bool {
        matches!(
            self,
            Self::SequenceConflict | Self::VariableLengthWithSequenceConflict
        )
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct CandidateInspection {
    pub(super) exact_artifact_match: bool,
    pub(super) parser_omission: bool,
    pub(super) work_limited: Option<WorkLimitHit>,
    pub(super) pending: bool,
}

impl CandidateInspection {
    pub(super) const fn omitted(work_limited: bool) -> Self {
        Self {
            exact_artifact_match: false,
            parser_omission: true,
            work_limited: if work_limited {
                Some(WorkLimitHit)
            } else {
                None
            },
            pending: true,
        }
    }
}

pub(super) enum ParseOutcome<T> {
    Complete(T),
    Contradicted,
    WorkLimit,
    Omitted,
}

#[derive(Default)]
pub(super) struct RecordReportTotals {
    pub(super) records: usize,
    pub(super) metadata_bytes: usize,
}

impl RecordReportTotals {
    pub(super) fn include(&mut self, report: &RecordParseReport, limits: RecordLimits) -> bool {
        let Some(records) = self.records.checked_add(report.records().len()) else {
            return false;
        };
        let Some(metadata_bytes) = self.metadata_bytes.checked_add(report.metadata_bytes()) else {
            return false;
        };
        if records > limits.max_records || metadata_bytes > limits.max_report_bytes {
            return false;
        }
        self.records = records;
        self.metadata_bytes = metadata_bytes;
        true
    }
}

pub(super) fn record_candidate_examined(job: Option<&Job>) -> Result<(), RecoveryExecutionError> {
    if let Some(job) = job {
        job.check_cancelled()?;
        record_job_work(
            job,
            Phase::TransformDiscovery,
            Counter::CandidatesExamined,
            1,
        )?;
    }
    Ok(())
}

pub(super) fn all_frame_indices(frame_count: usize) -> Result<Vec<usize>, RecoveryExecutionError> {
    let mut indices = reserve_exact(
        frame_count,
        "record gate header frame index allocation failed",
    )?;
    indices.extend(0..frame_count);
    Ok(indices)
}

pub(super) fn total_indexed_bytes(
    frames: &[DecodedFrameOutput],
    indices: &[usize],
) -> Result<usize, RecoveryExecutionError> {
    indices.iter().try_fold(0_usize, |total, index| {
        let frame = frames
            .get(*index)
            .ok_or_else(|| invalid_policy("record gate alternative references a missing frame"))?;
        total
            .checked_add(frame.bytes.len())
            .ok_or_else(|| invalid_policy("record gate input byte count overflowed"))
    })
}

pub(super) fn reserve_schema_work(
    used_work: &mut usize,
    requested_work: usize,
    work_limit: usize,
) -> Result<bool, RecoveryExecutionError> {
    if requested_work > work_limit.saturating_sub(*used_work) {
        return Ok(false);
    }
    *used_work = used_work
        .checked_add(requested_work)
        .ok_or_else(|| invalid_policy("record gate work count overflowed"))?;
    Ok(true)
}

pub(super) fn accepted_record_schema(
    context: &SchemaScreenContext<'_>,
    schema: RecordSchema,
    strategy: RecordSchemaStrategy,
    artifact_receipt: RecordGroupReceipt,
    parse_reports: Option<&[&RecordParseReport]>,
) -> Result<AcceptedRecordSchema, RecoveryExecutionError> {
    if artifact_receipt.output_length.is_none() || artifact_receipt.output_sha256.is_none() {
        return Err(invalid_policy(
            "validated artifact record receipt is incomplete",
        ));
    }
    let mut frame_indices = reserve_exact(
        context.frame_indices.len(),
        "accepted schema frame index allocation failed",
    )?;
    let mut frame_identities = reserve_exact(
        context.frame_indices.len(),
        "accepted schema frame identity allocation failed",
    )?;
    if parse_reports.is_some_and(|reports| reports.len() != context.frame_indices.len()) {
        return Err(invalid_policy(
            "accepted schema parse report count differs from its frames",
        ));
    }
    for frame_index in context.frame_indices {
        let frame_position = frame_indices.len();
        let frame = context
            .frames
            .get(*frame_index)
            .ok_or_else(|| invalid_policy("accepted schema frame identity is missing"))?;
        frame_indices.push(*frame_index);
        frame_identities.push(AcceptedFrameIdentity {
            frame_index: *frame_index,
            input_node_id: frame.input_node_id,
            context: frame.context.clone(),
            session_order: frame.session_order,
            stream_offset: frame.stream_offset,
            frame_byte_length: frame.bytes.len(),
            frame_bytes_sha256: if let Some(reports) = parse_reports {
                let report = reports
                    .get(frame_position)
                    .ok_or_else(|| invalid_policy("accepted schema parse report is missing"))?;
                if report.input_length() != frame.bytes.len() || report.schema() != &schema {
                    return Err(invalid_policy(
                        "accepted schema parse report changed before receipt creation",
                    ));
                }
                report.input_sha256().to_owned()
            } else {
                l2_workbench::sha256(&frame.bytes)
            },
        });
    }
    Ok(AcceptedRecordSchema {
        schema,
        strategy,
        frame_indices,
        frame_identities,
        artifact_receipt,
        artifact_format: context.parser_format,
    })
}
