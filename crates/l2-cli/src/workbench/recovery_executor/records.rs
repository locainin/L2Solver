mod paged;
use paged::IndexedInput;
pub(super) use paged::PageStep;

use super::super::records as record_service;
use super::evidence::{add_transaction_edge, add_transaction_links};
use super::{
    DERIVED_REASON, Executor, RECORD_SCHEMA_SELECTED_FROM_REASON, RecoveryCandidateId,
    RecoveryExecutionError, RecoveryOmission, RecoveryStage, RecoveryTask,
};
use crate::arguments::RecordCountSource;
use l2_workbench::{
    evidence::{Case, Edge, EvidenceError, EvidenceStatus},
    protocol::{RecordError, RecordSchema},
    recovery::{RecoveryError, RecoveryResource, RecoveryResult},
};
use serde_json::json;
use std::error::Error;

pub(super) fn discovered_record_task_allowed(
    kind: &str,
    details: &serde_json::Value,
    task: &RecoveryTask,
) -> bool {
    if kind != "record_candidate" || !matches!(task, RecoveryTask::TransformDiscovery) {
        return true;
    }

    // One observed record cannot corroborate an inferred grouping relationship
    details
        .get("record_count")
        .and_then(serde_json::Value::as_u64)
        .is_some_and(|record_count| record_count > 1)
}

#[derive(Clone, Copy)]
struct RecordPrepareContext<'a> {
    candidate_id: RecoveryCandidateId,
    input_node_ids: &'a [u64],
    origins: &'a [u64],
    schema: &'a RecordSchema,
    remaining_work: usize,
    report_work_limited: bool,
}

struct RecordCommitArtifacts {
    recovery: record_service::service::RecoveryRecordServiceOutcome,
    children: Vec<u64>,
    derived: bool,
    receipt_node_id: u64,
}

impl Executor<'_> {
    pub(super) fn execute_record_candidate(
        &mut self,
        candidate_id: RecoveryCandidateId,
        candidate: &l2_workbench::recovery::RecoveryCandidate,
        schema: &RecordSchema,
        indexed: Option<IndexedInput>,
    ) -> Result<(), RecoveryExecutionError> {
        let mut input_node_ids = Vec::new();
        let mut origin_node_ids = Vec::new();
        for input in candidate.inputs() {
            let input_node_id = input
                .origin_node_ids()
                .first()
                .copied()
                .ok_or(RecoveryError::InvariantFailure)?;
            input_node_ids.push(input_node_id);
            origin_node_ids.extend_from_slice(input.origin_node_ids());
        }
        let input_length = self
            .coordinator
            .input_blobs(self.case, candidate_id)?
            .iter()
            .try_fold(0_usize, |total, blob| total.checked_add(blob.bytes.len()))
            .ok_or_else(|| {
                RecoveryExecutionError::InvalidPolicy(
                    "record batch input length overflowed".to_owned(),
                )
            })?;
        let task = RecoveryTask::AssembleRecords(schema.clone());
        if !self.charge_work(candidate_id, &task, &origin_node_ids, input_length)? {
            return Ok(());
        }
        if input_length > self.policy.record_limits.max_input_bytes {
            return self.finish_resource_exhausted(
                candidate_id,
                task,
                &origin_node_ids,
                RecoveryResource::TotalInputBytes,
                (self.policy.record_limits.max_input_bytes, 0, input_length),
            );
        }
        self.run_records(
            candidate_id,
            &input_node_ids,
            &origin_node_ids,
            schema,
            indexed,
        )
    }

    fn run_records(
        &mut self,
        candidate_id: RecoveryCandidateId,
        input_node_ids: &[u64],
        origins: &[u64],
        schema: &RecordSchema,
        indexed: Option<IndexedInput>,
    ) -> Result<(), RecoveryExecutionError> {
        let Some(prepared) =
            self.prepare_records(candidate_id, input_node_ids, origins, schema, indexed)?
        else {
            return Ok(());
        };
        let retained_output_bytes = prepared.retained_output_bytes().map_err(|source| {
            RecoveryExecutionError::Operational {
                stage: RecoveryStage::AssembleRecords,
                source: Box::new(source),
            }
        })?;
        let task = RecoveryTask::AssembleRecords(schema.clone());
        if !self.check_output(candidate_id, &task, origins, retained_output_bytes)? {
            return Ok(());
        }
        if !self.charge_work(candidate_id, &task, origins, retained_output_bytes)? {
            return Ok(());
        }
        self.commit_records(candidate_id, origins, schema, prepared)
    }

    fn prepare_records(
        &mut self,
        candidate_id: RecoveryCandidateId,
        input_node_ids: &[u64],
        origins: &[u64],
        schema: &RecordSchema,
        indexed: Option<IndexedInput>,
    ) -> Result<Option<record_service::service::PreparedRecordService>, RecoveryExecutionError>
    {
        let (remaining_work, work_limit, work_used) = self.record_phase_work_budget()?;
        if remaining_work == 0 {
            self.finish_resource_exhausted(
                candidate_id,
                RecoveryTask::AssembleRecords(schema.clone()),
                origins,
                RecoveryResource::WorkBytes,
                (work_limit, work_used, 1),
            )?;
            return Ok(None);
        }
        let mut record_limits = self.policy.record_limits;
        let report_work_limited = remaining_work < record_limits.max_report_bytes;
        record_limits.max_report_bytes = record_limits.max_report_bytes.min(remaining_work);
        let prepared = if let Some(indexed) = indexed {
            indexed.and_then(|cursor| {
                record_service::service::prepare_index(self.case, *cursor, schema, record_limits)
            })
        } else {
            record_service::service::prepare_recovery(
                self.case,
                &record_service::service::RecordServiceInput {
                    selected_node_ids: input_node_ids,
                    count_sources: None::<&[RecordCountSource]>,
                    schema,
                    limits: record_limits,
                },
            )
        };
        match prepared {
            Ok(prepared) => Ok(Some(prepared)),
            Err(error) => self.handle_record_prepare_error(
                RecordPrepareContext {
                    candidate_id,
                    input_node_ids,
                    origins,
                    schema,
                    remaining_work,
                    report_work_limited,
                },
                error,
            ),
        }
    }

    fn handle_record_prepare_error(
        &mut self,
        context: RecordPrepareContext<'_>,
        error: Box<dyn Error>,
    ) -> Result<Option<record_service::service::PreparedRecordService>, RecoveryExecutionError>
    {
        let RecordPrepareContext {
            candidate_id,
            input_node_ids,
            origins,
            schema,
            remaining_work,
            report_work_limited,
        } = context;
        if report_work_limited
            && let Some(RecordError::ReportTooLarge { bytes, .. }) =
                error.downcast_ref::<RecordError>()
        {
            let requested = *bytes;
            if !self.charge_work(
                candidate_id,
                &RecoveryTask::AssembleRecords(schema.clone()),
                origins,
                remaining_work.min(requested),
            )? {
                return Ok(None);
            }
            let (_, limit, used) = self.record_phase_work_budget()?;
            let additional = requested.saturating_sub(remaining_work);
            self.finish_resource_exhausted(
                candidate_id,
                RecoveryTask::AssembleRecords(schema.clone()),
                origins,
                RecoveryResource::WorkBytes,
                (limit, used, additional),
            )?;
            return Ok(None);
        }
        if let Some(RecordError::OutputTooLarge { length, maximum }) =
            error.downcast_ref::<RecordError>()
            && *maximum == self.policy.resources.max_output_bytes
            && !self.check_output(
                candidate_id,
                &RecoveryTask::AssembleRecords(schema.clone()),
                origins,
                *length,
            )?
        {
            return Ok(None);
        }
        self.handle_record_error(candidate_id, input_node_ids, origins, error)?;
        Ok(None)
    }

    fn commit_records(
        &mut self,
        candidate_id: RecoveryCandidateId,
        origins: &[u64],
        schema: &RecordSchema,
        prepared: record_service::service::PreparedRecordService,
    ) -> Result<(), RecoveryExecutionError> {
        let parsed_record_count = prepared.parsed_record_count();
        let input_count = prepared.input_count();
        let report_nodes = self
            .record_schema_report_links
            .get(&candidate_id)
            .map(|reports| reports.as_slice().to_vec())
            .unwrap_or_default();
        // Caller-supplied schemas keep the existing individual issue evidence
        let inferred = !report_nodes.is_empty() && !self.plan.record_schemas.contains(schema);
        let committed = match self.commit_record_artifacts(
            candidate_id,
            origins,
            &report_nodes,
            prepared,
            inferred,
        ) {
            Ok(committed) => committed,
            Err(error) => {
                self.finish_case_evidence_quota(
                    candidate_id,
                    RecoveryTask::AssembleRecords(schema.clone()),
                    origins,
                    error,
                )?;
                return Ok(());
            }
        };
        if let Some(progress) = &self.job {
            progress.parsed_records_committed(parsed_record_count)?;
            progress.record_input_applications_committed(input_count)?;
        }
        if let Some(links) = self.record_schema_report_links.get_mut(&candidate_id) {
            links.mark_linked(committed.receipt_node_id);
        }
        for rejected in committed.recovery.rejected_inputs {
            self.omissions.push(RecoveryOmission::RecordInputRejected {
                input_index: rejected.input_index,
                input_node_id: rejected.input_node_id,
                error: rejected.error,
            });
        }
        if committed.derived {
            if report_nodes.is_empty() {
                self.enqueue_derived_children(candidate_id, &committed.children, false)?;
            } else {
                self.enqueue_discovered_record_children(candidate_id, &committed.children)?;
            }
        }
        Ok(())
    }

    fn commit_record_artifacts(
        &mut self,
        candidate_id: RecoveryCandidateId,
        origins: &[u64],
        report_nodes: &[u64],
        prepared: record_service::service::PreparedRecordService,
        inferred: bool,
    ) -> Result<RecordCommitArtifacts, RecoveryExecutionError> {
        let export = !self.snapshot_candidates;
        self.case_transaction_and_finish_with_context(candidate_id, |case, _, index| {
            let issues = if inferred {
                record_service::service::RecordGroupIssues::Receipt(&index.record_candidates)
            } else {
                record_service::service::RecordGroupIssues::Individual
            };
            let input_count = prepared.input_count();
            let ordered_origins = prepared.ordered_origins();
            let recovery_outcome = record_service::service::commit_recovery(case, prepared, issues, export)
                .map_err(map_record_commit_error)?;
            let outcome = &recovery_outcome.outcome;
            let rejected_inputs = &recovery_outcome.rejected_inputs;
            let receipt_node_id = outcome.receipt_node_id;
            // Paged batches emit their own ordered assembly links. Canonical
            // result links separately account for every equivalent origin
            if !ordered_origins {
                add_transaction_links(
                    case,
                    receipt_node_id,
                    origins,
                    "record_assembly",
                    EvidenceStatus::Observed,
                    "The receipt records the exact supplied schema, input digest, and assembly result",
                )?;
            }
            for report_node_id in report_nodes {
                add_transaction_edge(
                    case,
                    Edge {
                        from: *report_node_id,
                        to: receipt_node_id,
                        relation: "record_schema_selected_from".to_owned(),
                        status: EvidenceStatus::Unresolved,
                        reason: RECORD_SCHEMA_SELECTED_FROM_REASON.to_owned(),
                    },
                )?;
            }
            let derived = rejected_inputs.is_empty() || rejected_inputs.len() != input_count;
            let children = if derived {
                record_children(case, &outcome.group_node_ids)
            } else {
                Vec::new()
            };
            for child in &children {
                super::evidence::add_transaction_edge(
                    case,
                    l2_workbench::evidence::Edge {
                        from: *child,
                        to: receipt_node_id,
                        relation: "derived_from".to_owned(),
                        status: EvidenceStatus::Observed,
                        reason: DERIVED_REASON.to_owned(),
                    },
                )?;
            }
            let result = if derived {
                RecoveryResult::Derived {
                    evidence_node_id: receipt_node_id,
                }
            } else {
                RecoveryResult::Rejected {
                    node_id: receipt_node_id,
                }
            };
            Ok((
                RecordCommitArtifacts {
                    recovery: recovery_outcome,
                    children,
                    derived,
                    receipt_node_id,
                },
                result,
            ))
        })
    }

    fn handle_record_error(
        &mut self,
        candidate_id: RecoveryCandidateId,
        input_node_ids: &[u64],
        origins: &[u64],
        error: Box<dyn Error>,
    ) -> Result<(), RecoveryExecutionError> {
        let Some(record_error) = error.downcast_ref::<RecordError>().cloned() else {
            return Err(RecoveryExecutionError::Operational {
                stage: RecoveryStage::AssembleRecords,
                source: error,
            });
        };
        match record_error {
            RecordError::TruncatedPreamble { .. }
            | RecordError::TruncatedRecord { .. }
            | RecordError::InvalidRecordLength { .. }
            | RecordError::LengthOverflow { .. }
            | RecordError::TrailingBytes { .. } => {
                let details =
                    json!({"input_nodes":input_node_ids,"reason":format!("{record_error:?}")});
                self.finish_json_receipt(
                    candidate_id,
                    origins,
                    super::runner::JsonReceiptSpec {
                        stage: RecoveryStage::AssembleRecords,
                        node_kind: "record_schema_rejected",
                        details,
                        relation: "record_parse_rejected",
                        status: EvidenceStatus::ConstraintFailed,
                        reason: "The strict record parser found bytes that contradict the exact supplied schema",
                    },
                    |node_id| RecoveryResult::Rejected { node_id },
                )
            }
            RecordError::InputTooLarge { .. }
            | RecordError::IdentifierTooLarge { .. }
            | RecordError::TooManyRecords { .. }
            | RecordError::ReportTooLarge { .. }
            | RecordError::TooManyGroups { .. }
            | RecordError::OutputTooLarge { .. } => {
                self.omissions.push(RecoveryOmission::RecordService {
                    input_node_ids: input_node_ids.to_vec(),
                    error: record_error,
                });
                self.finish(candidate_id, RecoveryResult::Omitted)
            }
            other => Err(RecoveryExecutionError::Operational {
                stage: RecoveryStage::AssembleRecords,
                source: Box::new(other),
            }),
        }
    }
}

fn map_record_commit_error(source: Box<dyn Error>) -> RecoveryExecutionError {
    match source.downcast::<EvidenceError>() {
        Ok(error) => RecoveryExecutionError::Evidence(*error),
        Err(source) => RecoveryExecutionError::Operational {
            stage: RecoveryStage::AssembleRecords,
            source,
        },
    }
}

fn record_children(case: &Case, group_node_ids: &[u64]) -> Vec<u64> {
    group_node_ids
        .iter()
        .copied()
        .filter(|node_id| {
            case.node(*node_id).is_some_and(|node| {
                matches!(node.kind.as_str(), "record_object" | "record_candidate")
            })
        })
        .collect()
}

#[cfg(test)]
#[path = "../../../tests/workbench/recovery_executor_records.rs"]
mod tests;

#[cfg(test)]
mod regression_tests {
    use super::super::{
        RecoveryExecutionError, RecoveryPlan, RecoveryStage, normal_policy, runner::new_executor,
    };
    use l2_workbench::{
        evidence::Case,
        protocol::{
            ByteField, ByteOrder, IntegerField, RecordCount, RecordError, RecordLengthMeaning,
            RecordSchema,
        },
        recovery::RecoveryTask,
    };

    #[test]
    fn handle_record_error_propagates_allocation_failed_as_fatal()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut case = Case::new();
        let node =
            case.add_bytes_node("tcp_byte_run", b"abcd", Vec::new(), serde_json::json!({}))?;
        let plan = RecoveryPlan::default();
        let policy = normal_policy(&case)?;
        let mut executor = new_executor(&mut case, &plan, policy, true, None, None)?;
        let schema = RecordSchema {
            records_offset: 0,
            count: RecordCount::UntilEnd,
            identifier: ByteField {
                offset: 0,
                width: 1,
            },
            sequence: IntegerField {
                offset: 1,
                width: 1,
                byte_order: ByteOrder::BigEndian,
            },
            length: IntegerField {
                offset: 2,
                width: 1,
                byte_order: ByteOrder::BigEndian,
            },
            data_offset: 3,
            length_meaning: RecordLengthMeaning::PayloadBytes,
            sequence_base: 0,
            terminal_sequence: None,
        };
        let enqueue = executor.coordinator.enqueue(
            executor.case,
            node,
            RecoveryTask::AssembleRecords(schema),
        )?;
        let Some(candidate_id) = super::super::scheduler::enqueue_candidate_id(&enqueue) else {
            return Err("expected candidate id".into());
        };
        let outcome = executor.handle_record_error(
            candidate_id,
            &[node],
            &[node],
            Box::new(RecordError::AllocationFailed),
        );
        assert!(matches!(
            outcome,
            Err(RecoveryExecutionError::Operational {
                stage: RecoveryStage::AssembleRecords,
                ..
            })
        ));
        assert_eq!(executor.omissions.len(), 0);
        Ok(())
    }
}
