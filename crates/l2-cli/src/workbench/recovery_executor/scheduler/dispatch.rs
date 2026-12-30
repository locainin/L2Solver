use crate::workbench::{
    framing_materialize::FramingSelectionBasis,
    recovery_executor::{
        CONTEXT_REASON, Executor, RecoveryCandidateId, RecoveryExecutionError,
        RecoveryExecutionPolicy, RecoveryOmission, RecoveryTask,
        evidence::{add_transaction_links, canonical_result_link},
        validation::classify_validation,
    },
};
use l2_workbench::{
    artifact::ArtifactValidator,
    recovery::{
        ContextRegistration, RecoveryCandidate, RecoveryCandidateState, RecoveryError,
        RecoveryResource, RecoveryResult,
    },
};

struct CandidateInputs {
    task: RecoveryTask,
    input_node: u64,
    origins: Vec<u64>,
    input_length: usize,
}

const fn transform_input_limit(
    task: &RecoveryTask,
    input_length: usize,
    policy: &RecoveryExecutionPolicy,
) -> Option<(RecoveryResource, usize)> {
    match task {
        RecoveryTask::Transform(_) if input_length > policy.derivation_limits.max_input_bytes => {
            Some((
                RecoveryResource::InputBytesPerItem,
                policy.derivation_limits.max_input_bytes,
            ))
        }
        RecoveryTask::Transform(_)
            if input_length > policy.decode_batch_limits.total_input_bytes =>
        {
            Some((
                RecoveryResource::TotalInputBytes,
                policy.decode_batch_limits.total_input_bytes,
            ))
        }
        _ => None,
    }
}

impl Executor<'_> {
    pub(super) fn refresh_late_context(
        &mut self,
        candidate_id: RecoveryCandidateId,
    ) -> Result<(), RecoveryExecutionError> {
        let candidate = self
            .coordinator
            .candidate(candidate_id)
            .ok_or(RecoveryError::UnknownCandidate { id: candidate_id })?;
        let RecoveryCandidateState::ContextPending { result, .. } = candidate.state() else {
            return Ok(());
        };
        let result = result.clone();
        let task = candidate.task().clone();
        let Some((result_node, relation, status)) = canonical_result_link(&result) else {
            return Err(RecoveryError::InvariantFailure.into());
        };
        let pending = candidate.pending_origin_node_ids().to_vec();
        let relation = relation.to_owned();
        self.case_transaction(|case| {
            add_transaction_links(
                case,
                result_node,
                &pending,
                &relation,
                status,
                CONTEXT_REASON,
            )
        })?;
        match self.coordinator.refresh_context(self.case, candidate_id)? {
            ContextRegistration::Complete => {
                self.enqueue_late_validated_expansions(candidate_id, &task, &result)?;
                Ok(())
            }
            ContextRegistration::Pending { .. } => Err(RecoveryError::InvariantFailure.into()),
            ContextRegistration::ResourceExhausted {
                resource,
                limit,
                used,
                requested,
            } => {
                self.omissions.push(RecoveryOmission::ResourceExhausted {
                    task,
                    input_node_ids: pending,
                    resource,
                    limit,
                    used,
                    requested,
                });
                Ok(())
            }
        }
    }

    fn enqueue_late_validated_expansions(
        &mut self,
        parent_id: RecoveryCandidateId,
        task: &RecoveryTask,
        result: &RecoveryResult,
    ) -> Result<(), RecoveryExecutionError> {
        if task != &RecoveryTask::StructuralValidation {
            return Ok(());
        }
        let RecoveryResult::ObservedValidation { node_id } = result else {
            return Ok(());
        };
        let format = self
            .case
            .node(*node_id)
            .and_then(|node| node.details.get("format"))
            .and_then(serde_json::Value::as_str);
        if !matches!(format, Some("der" | "png" | "zip")) {
            return Ok(());
        }

        // Enqueuing can mutate the executor. Only keep one ordered page
        // outside the index borrow, with the exact count of visited inputs
        let (mut after, mut seen) = (0, 0);
        loop {
            let exact_inputs = self
                .case_index
                .validated_range_inputs(*node_id, after, seen)?;
            let Some(&last) = exact_inputs.last() else {
                break;
            };
            after = last;
            seen += exact_inputs.len();
            for exact_input in exact_inputs {
                self.enqueue_validated_task(
                    parent_id,
                    exact_input,
                    &RecoveryTask::RecursiveExpansion,
                )?;
            }
        }
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn execute_candidate(
        &mut self,
        candidate_id: RecoveryCandidateId,
    ) -> Result<(), RecoveryExecutionError> {
        let candidate = self
            .coordinator
            .candidate(candidate_id)
            .ok_or(RecoveryError::UnknownCandidate { id: candidate_id })?
            .clone();
        let task = candidate.task().clone();
        if task == RecoveryTask::FramingDiscovery {
            return self.run_framing_discovery(candidate_id);
        }
        if task == RecoveryTask::RecordDiscovery {
            return self.run_record_discovery(candidate_id);
        }
        if matches!(
            task,
            RecoveryTask::RelationalTransformDiscovery
                | RecoveryTask::RelationalTransformDiscoveryIncremental
        ) {
            return self.run_relational_transform_discovery(candidate_id);
        }
        if let RecoveryTask::AssembleRecords(schema) = &task {
            return self.execute_record_candidate(candidate_id, &candidate, schema, None);
        }
        if self.reject_expansion_at_depth(candidate_id, &candidate, &task)? {
            return Ok(());
        }
        let Some(inputs) = self.prepare_candidate_inputs(candidate_id, &candidate, task)? else {
            return Ok(());
        };
        self.execute_candidate_task(candidate_id, &candidate, &inputs)
    }

    fn reject_expansion_at_depth(
        &mut self,
        candidate_id: RecoveryCandidateId,
        candidate: &RecoveryCandidate,
        task: &RecoveryTask,
    ) -> Result<bool, RecoveryExecutionError> {
        if task != &RecoveryTask::RecursiveExpansion
            || candidate.depth() < self.policy.resources.max_depth
        {
            return Ok(false);
        }
        let origins = candidate
            .inputs()
            .first()
            .ok_or(RecoveryError::InvariantFailure)?
            .origin_node_ids();
        self.finish_resource_exhausted(
            candidate_id,
            task.clone(),
            origins,
            RecoveryResource::RecursionDepth,
            (self.policy.resources.max_depth, candidate.depth(), 1),
        )?;
        Ok(true)
    }

    fn prepare_candidate_inputs(
        &mut self,
        candidate_id: RecoveryCandidateId,
        candidate: &RecoveryCandidate,
        task: RecoveryTask,
    ) -> Result<Option<CandidateInputs>, RecoveryExecutionError> {
        let input = candidate
            .inputs()
            .first()
            .ok_or(RecoveryError::InvariantFailure)?;
        let input_node = input
            .origin_node_ids()
            .first()
            .copied()
            .ok_or(RecoveryError::InvariantFailure)?;
        let origins = input.origin_node_ids().to_vec();
        let input_length = self
            .coordinator
            .input_blob(self.case, candidate_id)?
            .bytes
            .len();
        if !self.charge_work(candidate_id, &task, input.origin_node_ids(), input_length)? {
            return Ok(None);
        }
        if let Some((resource, limit)) = transform_input_limit(&task, input_length, &self.policy) {
            self.finish_resource_exhausted(
                candidate_id,
                task,
                &origins,
                resource,
                (limit, 0, input_length),
            )?;
            return Ok(None);
        }
        Ok(Some(CandidateInputs {
            task,
            input_node,
            origins,
            input_length,
        }))
    }

    fn execute_candidate_task(
        &mut self,
        candidate_id: RecoveryCandidateId,
        candidate: &RecoveryCandidate,
        inputs: &CandidateInputs,
    ) -> Result<(), RecoveryExecutionError> {
        match &inputs.task {
            RecoveryTask::Transform(recipe) => {
                self.run_transform(candidate_id, inputs.input_node, recipe)
            }
            RecoveryTask::TransformDiscovery => {
                self.run_transform_discovery(candidate_id, inputs.input_node, inputs.input_length)
            }
            RecoveryTask::FramingDiscovery => self.run_framing_discovery(candidate_id),
            RecoveryTask::MaterializeFraming(rule) => {
                let basis = self
                    .framing_selection_bases
                    .get(&candidate_id)
                    .copied()
                    .unwrap_or(FramingSelectionBasis::CallerSupplied {});
                self.run_framing(
                    candidate_id,
                    inputs.input_node,
                    &inputs.origins,
                    rule,
                    basis,
                )
            }
            RecoveryTask::EmbeddedDiscovery => self.run_embedded(candidate_id, &inputs.origins),
            RecoveryTask::StructuralValidation => {
                self.run_structural_validation(candidate_id, inputs)
            }
            RecoveryTask::RecursiveExpansion => {
                self.run_expansion(candidate_id, &inputs.origins, inputs.input_node)
            }
            RecoveryTask::AssembleRecords(schema) => {
                self.execute_record_candidate(candidate_id, candidate, schema, None)
            }
            RecoveryTask::RecordDiscovery => self.run_record_discovery(candidate_id),
            RecoveryTask::RelationalTransformDiscovery
            | RecoveryTask::RelationalTransformDiscoveryIncremental => {
                self.run_relational_transform_discovery(candidate_id)
            }
        }
    }

    fn run_structural_validation(
        &mut self,
        candidate_id: RecoveryCandidateId,
        inputs: &CandidateInputs,
    ) -> Result<(), RecoveryExecutionError> {
        let available_work = self.coordinator.remaining_work_bytes();
        let configured_zip_work = self
            .policy
            .artifact_validation_policy
            .zip_limits
            .max_total_expanded_bytes;
        let global_zip_work_limited = available_work <= configured_zip_work;
        let mut validation_policy = self.policy.artifact_validation_policy;
        validation_policy.zip_limits.max_total_expanded_bytes =
            configured_zip_work.min(available_work);
        let validator = ArtifactValidator::new(validation_policy)
            .map_err(|error| RecoveryExecutionError::InvalidPolicy(error.to_string()))?;
        let attempt = {
            let input = self.coordinator.input_blob(self.case, candidate_id)?;
            classify_validation(validator.validate(&input.bytes), global_zip_work_limited)?
        };
        if attempt.zip_work_bytes > 0
            && !self.charge_work(
                candidate_id,
                &RecoveryTask::StructuralValidation,
                &inputs.origins,
                attempt.zip_work_bytes,
            )?
        {
            return Ok(());
        }
        let global_zip_work_request = attempt.global_zip_work_request;
        self.run_validation(
            candidate_id,
            &inputs.origins,
            inputs.input_node,
            inputs.input_length,
            attempt.decision,
        )?;
        if let Some(requested) = global_zip_work_request {
            self.record_validation_work_limit(&inputs.origins, requested);
        }
        Ok(())
    }

    fn record_validation_work_limit(&mut self, origins: &[u64], requested: usize) {
        // The archive boundary can validate while bounded member extraction stays incomplete
        let resource = RecoveryResource::WorkBytes;
        let limit = self.policy.resources.max_work_bytes;
        let used = self.coordinator.work_bytes_charged();
        self.omissions.push(RecoveryOmission::ResourceExhausted {
            task: RecoveryTask::StructuralValidation,
            input_node_ids: origins.to_vec(),
            resource,
            limit,
            used,
            requested,
        });
    }
}
