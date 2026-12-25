use super::super::super::case_scan::{ScanAdmission, case_scan_work_bounds, preflight_scan};
use super::super::super::diagnostics::{
    FunnelCohortKey, record_cohort_enqueue, record_cohort_omission, register_funnel_cohort,
};
use super::super::super::{
    Executor, RecoveryCandidateId, RecoveryExecutionError, RecoveryOmission, RecoveryTask,
};
use super::super::input::{
    RecordCohortKey, RecordCohortOrigin, RecordDiscoveryInputOmissions, RecordDiscoveryPlan,
    RecordFrameInput, apply_input_limits,
};
use super::super::{collect_input_plan_excluding, input_omissions};
use super::types::{
    LearningSample, PendingRecordSuffix, RecordDiscoveryContext, RecordReportOutput,
    STATUS_NO_CANDIDATES, operational,
};
use l2_workbench::{
    job::RecoveryTransitionStage,
    protocol::RecordSchemaProposalLimits,
    recovery::{EnqueueOutcome, RecoveryError, RecoveryResource},
};
use serde_json::Value;
use std::{collections::HashMap, sync::Arc};

impl Executor<'_> {
    fn record_discovery_snapshot(
        &mut self,
    ) -> Result<Option<Arc<RecordDiscoveryPlan>>, RecoveryExecutionError> {
        let snapshot = self.policy.record_discovery_snapshot.clone();
        let finish_plan =
            |plan: &RecordDiscoveryPlan,
             limits: RecordSchemaProposalLimits|
             -> Result<Option<Arc<RecordDiscoveryPlan>>, RecoveryExecutionError> {
                Ok(Some(Arc::new(apply_input_limits(plan.clone(), limits)?)))
            };
        if let Some(snapshot) = &snapshot {
            let suffix_ok = self.charge_record_case_work(snapshot.scan_work())?;
            if !suffix_ok {
                self.omissions.extend(input_omissions(&snapshot.plan));
                return Ok(None);
            }
            let suffix_bound = snapshot.node_suffix_scan_bound(self.case)?;
            let remaining = self.record_case_scan_remaining()?;
            match preflight_scan(suffix_bound, remaining, || {
                snapshot.inspect_case_suffix(self.case)
            })? {
                ScanAdmission::Scanned { value, work } => {
                    if !self.charge_record_case_work(work)? {
                        self.omissions.extend(input_omissions(&snapshot.plan));
                        return Ok(None);
                    }
                    if value {
                        return finish_plan(
                            &snapshot.plan,
                            self.policy.record_schema_proposal_limits,
                        );
                    }
                }
                ScanAdmission::Exhausted { requested } => {
                    self.record_case_scan_exhausted(requested)?;
                    self.omissions.extend(input_omissions(&snapshot.plan));
                    return Ok(None);
                }
            }
        }
        let scan_bound = case_scan_work_bounds(self.case)?.record;
        let remaining = self.record_case_scan_remaining()?;
        let derived_discovery = &self.derived_discovery;
        let admission = preflight_scan(scan_bound, remaining, || {
            let plan = collect_input_plan_excluding(self.case, |node_id| {
                derived_discovery.has_context(node_id)
            })?;
            let work = plan.graph_work;
            Ok((Arc::new(plan), work))
        })?;
        match admission {
            ScanAdmission::Scanned { value, work } if self.charge_record_case_work(work)? => {
                finish_plan(&value, self.policy.record_schema_proposal_limits)
            }
            ScanAdmission::Scanned { .. } => {
                if let Some(snapshot) = &snapshot {
                    self.omissions.extend(input_omissions(&snapshot.plan));
                }
                Ok(None)
            }
            ScanAdmission::Exhausted { requested } => {
                self.record_case_scan_exhausted(requested)?;
                if let Some(snapshot) = &snapshot {
                    self.omissions.extend(input_omissions(&snapshot.plan));
                }
                Ok(None)
            }
        }
    }

    pub(in crate::workbench::recovery_executor) fn enqueue_record_discovery_if_enabled(
        &mut self,
    ) -> Result<(), RecoveryExecutionError> {
        if self.plan.discover_records {
            self.enqueue_record_discovery()?;
        }
        Ok(())
    }

    fn enqueue_record_discovery(&mut self) -> Result<(), RecoveryExecutionError> {
        let Some(plan) = self.record_discovery_snapshot()? else {
            return Ok(());
        };
        self.enqueue_record_discovery_plan((*plan).clone(), None)
    }

    pub(in crate::workbench::recovery_executor) fn enqueue_relational_record_discovery(
        &mut self,
        key: RecordCohortKey,
        frames: Vec<RecordFrameInput>,
    ) -> Result<(), RecoveryExecutionError> {
        if !self.plan.discover_records || frames.is_empty() {
            return Ok(());
        }
        let mut plan = RecordDiscoveryPlan::default();
        plan.application_cohorts.insert(key.clone(), frames.clone());
        plan.cohorts.insert(key, frames);
        let plan = apply_input_limits(plan, self.policy.record_schema_proposal_limits)?;
        self.enqueue_record_discovery_plan(plan, None)
    }

    pub(in crate::workbench::recovery_executor) fn enqueue_derived_record_discovery(
        &mut self,
        key: RecordCohortKey,
        frames: Vec<(RecoveryCandidateId, RecordFrameInput)>,
    ) -> Result<(), RecoveryExecutionError> {
        if !self.plan.discover_records || frames.is_empty() {
            return Ok(());
        }
        if !matches!(&key.origin, RecordCohortOrigin::Transformed { .. }) {
            return Err(RecoveryError::InvariantFailure.into());
        }
        let mut parent_by_frame = HashMap::new();
        parent_by_frame
            .try_reserve(frames.len())
            .map_err(|source| operational("derived record parent allocation failed", source))?;
        let mut inputs = Vec::new();
        inputs
            .try_reserve_exact(frames.len())
            .map_err(|source| operational("derived record input allocation failed", source))?;
        for (parent, frame) in frames {
            if parent_by_frame.insert(frame.node_id, parent).is_some() {
                return Err(RecoveryError::InvariantFailure.into());
            }
            inputs.push(frame);
        }
        let mut plan = RecordDiscoveryPlan::default();
        plan.application_cohorts.insert(key.clone(), inputs.clone());
        plan.cohorts.insert(key, inputs);
        let plan = apply_input_limits(plan, self.policy.record_schema_proposal_limits)?;
        self.enqueue_record_discovery_plan(plan, Some(&parent_by_frame))
    }

    fn enqueue_record_discovery_plan(
        &mut self,
        plan: RecordDiscoveryPlan,
        derived_parents: Option<&HashMap<u64, RecoveryCandidateId>>,
    ) -> Result<(), RecoveryExecutionError> {
        for (source_id, omission) in &plan.omissions {
            for (reason, count) in &omission.reason_counts {
                let input_node_id = omission
                    .examples
                    .iter()
                    .find(|example| {
                        example.get("reason").and_then(Value::as_str) == Some(reason.as_ref())
                    })
                    .and_then(|example| example.get("frame_node_id"))
                    .and_then(Value::as_u64);
                record_cohort_omission(
                    self,
                    RecoveryTransitionStage::Schema,
                    source_id.as_deref(),
                    input_node_id,
                    *count,
                    reason,
                )?;
            }
        }
        self.omissions.extend(input_omissions(&plan));
        for (key, frames) in &plan.application_cohorts {
            if matches!(&key.origin, RecordCohortOrigin::Relational { .. }) {
                continue;
            }
            let source_eligibility_omissions = plan
                .omissions
                .get(&Some(key.source_id.clone()))
                .map_or(0, |omission| omission.eligibility_only().total);
            self.collect_relational_frame_samples(
                key,
                frames,
                source_eligibility_omissions == 0,
                source_eligibility_omissions,
            )?;
        }
        let contains_tcp_cohorts = plan
            .cohorts
            .keys()
            .any(|key| matches!(&key.origin, RecordCohortOrigin::TcpMaterialized));
        if contains_tcp_cohorts {
            let contains_immediate_cohorts = plan
                .cohorts
                .keys()
                .any(|key| !matches!(&key.origin, RecordCohortOrigin::TcpMaterialized));
            if contains_immediate_cohorts || self.deferred_record_discovery_plan.is_some() {
                return Err(RecoveryError::InvariantFailure.into());
            }
            self.deferred_record_discovery_plan = Some(plan);
            return Ok(());
        }
        self.enqueue_record_discovery_cohorts(&plan, derived_parents)
    }

    pub(in crate::workbench::recovery_executor) fn enqueue_deferred_record_discovery(
        &mut self,
    ) -> Result<bool, RecoveryExecutionError> {
        let Some(plan) = self.deferred_record_discovery_plan.take() else {
            return Ok(false);
        };
        self.enqueue_record_discovery_cohorts(&plan, None)?;
        Ok(true)
    }

    fn enqueue_record_discovery_cohorts(
        &mut self,
        plan: &RecordDiscoveryPlan,
        derived_parents: Option<&HashMap<u64, RecoveryCandidateId>>,
    ) -> Result<(), RecoveryExecutionError> {
        let task = RecoveryTask::RecordDiscovery;
        for (key, inputs) in &plan.cohorts {
            if inputs.is_empty() {
                continue;
            }
            let node_ids = frame_node_ids(inputs, "record discovery input allocation failed")?;
            let result = if let Some(parents) = derived_parents {
                let mut parent_child_pairs = Vec::new();
                parent_child_pairs
                    .try_reserve_exact(inputs.len())
                    .map_err(|source| {
                        operational("derived record pair allocation failed", source)
                    })?;
                for input in inputs {
                    let parent = parents
                        .get(&input.node_id)
                        .copied()
                        .ok_or(RecoveryError::InvariantFailure)?;
                    parent_child_pairs.push((parent, input.node_id));
                }
                self.coordinator.enqueue_derived_many(
                    self.case,
                    &parent_child_pairs,
                    task.clone(),
                )?
            } else {
                self.coordinator
                    .enqueue_nodes(self.case, &node_ids, task.clone())?
            };
            let candidate_id = super::super::super::scheduler::enqueue_candidate_id(&result);
            self.record_enqueue(result, &task, &node_ids)?;
            record_cohort_enqueue(
                self,
                RecoveryTransitionStage::Schema,
                &key.source_id,
                &node_ids,
                result,
            )?;
            let application_inputs = plan
                .application_cohorts
                .get(key)
                .ok_or(RecoveryError::InvariantFailure)?;
            register_record_funnel(self, key, application_inputs, result)?;
            if let Some(candidate_id) = candidate_id {
                let context = RecordDiscoveryContext {
                    key: key.clone(),
                    inputs: inputs.clone(),
                    application_inputs: Arc::from(application_inputs.clone()),
                    sampling: LearningSample::SessionPrefix,
                    omitted_frames: plan
                        .cohort_omitted_frames
                        .get(key)
                        .copied()
                        .unwrap_or_default(),
                    eligibility_omissions: plan
                        .omissions
                        .get(&Some(key.source_id.clone()))
                        .map(RecordDiscoveryInputOmissions::eligibility_only)
                        .unwrap_or_default(),
                };
                self.push_record_context(candidate_id, context, false)?;
            }
        }
        Ok(())
    }

    fn push_record_context(
        &mut self,
        candidate_id: RecoveryCandidateId,
        context: RecordDiscoveryContext,
        match_sampling: bool,
    ) -> Result<(), RecoveryExecutionError> {
        let contexts = self.record_discoveries.entry(candidate_id).or_default();
        if !contexts.iter().any(|existing| {
            (!match_sampling || existing.sampling == context.sampling)
                && existing.matches(
                    &context.key,
                    &context.inputs,
                    &context.application_inputs,
                    context.omitted_frames,
                )
        }) {
            contexts.try_reserve(1).map_err(|source| {
                operational("record discovery context allocation failed", source)
            })?;
            contexts.push(context);
        }
        Ok(())
    }

    fn record_case_scan_remaining(&self) -> Result<usize, RecoveryExecutionError> {
        let record_remaining = self
            .policy
            .record_phase_work_limit
            .checked_sub(self.record_phase_work_charged)
            .ok_or(RecoveryError::InvariantFailure)?;
        Ok(record_remaining.min(self.coordinator.remaining_work_bytes()))
    }

    fn record_case_scan_exhausted(
        &mut self,
        requested: usize,
    ) -> Result<(), RecoveryExecutionError> {
        let record_remaining = self
            .policy
            .record_phase_work_limit
            .checked_sub(self.record_phase_work_charged)
            .ok_or(RecoveryError::InvariantFailure)?;
        let (limit, used) = if requested > record_remaining {
            (
                self.policy.record_phase_work_limit,
                self.record_phase_work_charged,
            )
        } else {
            (
                self.policy.resources.max_work_bytes,
                self.coordinator.work_bytes_charged(),
            )
        };
        self.omissions.push(RecoveryOmission::ResourceExhausted {
            task: RecoveryTask::RecordDiscovery,
            input_node_ids: Vec::new(),
            resource: RecoveryResource::WorkBytes,
            limit,
            used,
            requested,
        });
        Ok(())
    }

    pub(super) fn defer_suffix_fallbacks(
        &mut self,
        candidate_id: RecoveryCandidateId,
        reports: &[RecordReportOutput],
    ) -> Result<(), RecoveryExecutionError> {
        for report in reports {
            let context = &report.context;
            if report.analysis.result != STATUS_NO_CANDIDATES
                || report.analysis.family_selection.is_some()
                || context.sampling != LearningSample::SessionPrefix
                || context.omitted_frames == 0
                || !matches!(context.key.origin, RecordCohortOrigin::TcpMaterialized)
            {
                continue;
            }
            let context_index = self
                .record_discoveries
                .get(&candidate_id)
                .and_then(|contexts| {
                    contexts.iter().position(|stored| {
                        stored.sampling == context.sampling
                            && stored.matches(
                                &context.key,
                                &context.inputs,
                                &context.application_inputs,
                                context.omitted_frames,
                            )
                    })
                })
                .ok_or(RecoveryError::InvariantFailure)?;
            if self.pending_record_suffixes.len() >= self.policy.resources.max_candidates {
                self.omissions.push(RecoveryOmission::ResourceExhausted {
                    task: RecoveryTask::RecordDiscovery,
                    input_node_ids: context.inputs.iter().map(|input| input.node_id).collect(),
                    resource: RecoveryResource::CandidateCount,
                    limit: self.policy.resources.max_candidates,
                    used: self.pending_record_suffixes.len(),
                    requested: 1,
                });
                continue;
            }
            self.pending_record_suffixes
                .try_reserve(1)
                .map_err(|source| operational("record suffix queue allocation failed", source))?;
            self.pending_record_suffixes.push_back(PendingRecordSuffix {
                candidate_id,
                context_index,
            });
        }
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn enqueue_next_record_suffix(
        &mut self,
    ) -> Result<bool, RecoveryExecutionError> {
        let Some(pending) = self.pending_record_suffixes.pop_front() else {
            return Ok(false);
        };
        let context = self
            .record_discoveries
            .get(&pending.candidate_id)
            .and_then(|contexts| contexts.get(pending.context_index))
            .cloned()
            .ok_or(RecoveryError::InvariantFailure)?;
        // Account for the full-cohort scan before choosing any later observations
        if !self.charge_record_case_work(context.application_inputs.len())? {
            return Ok(true);
        }
        let Some(inputs) = suffix_inputs(&context, self.policy.record_schema_proposal_limits)?
        else {
            return Ok(true);
        };
        let node_ids = frame_node_ids(&inputs, "record suffix node allocation failed")?;
        let task = RecoveryTask::RecordDiscovery;
        let outcome = self
            .coordinator
            .enqueue_nodes(self.case, &node_ids, task.clone())?;
        let candidate_id = match outcome {
            EnqueueOutcome::Queued(id)
            | EnqueueOutcome::Merged(id)
            | EnqueueOutcome::MergedNeedsContext(id)
            | EnqueueOutcome::CycleSkipped { candidate_id: id } => Some(id),
            EnqueueOutcome::ResourceExhausted { .. } => None,
        };
        self.record_enqueue(outcome, &task, &node_ids)?;
        record_cohort_enqueue(
            self,
            RecoveryTransitionStage::Schema,
            &context.key.source_id,
            &node_ids,
            outcome,
        )?;
        register_record_funnel(self, &context.key, &context.application_inputs, outcome)?;
        if let Some(candidate_id) = candidate_id {
            let mut later = context;
            later.inputs = inputs;
            later.sampling = LearningSample::SessionSuffix;
            self.push_record_context(candidate_id, later, true)?;
        }
        Ok(true)
    }
}

pub(super) fn frame_node_ids(
    frames: &[RecordFrameInput],
    message: &'static str,
) -> Result<Vec<u64>, RecoveryExecutionError> {
    let mut ids = Vec::new();
    ids.try_reserve_exact(frames.len())
        .map_err(|source| operational(message, source))?;
    ids.extend(frames.iter().map(|input| input.node_id));
    Ok(ids)
}

fn register_record_funnel(
    executor: &Executor<'_>,
    key: &RecordCohortKey,
    inputs: &[RecordFrameInput],
    result: EnqueueOutcome,
) -> Result<(), RecoveryExecutionError> {
    register_funnel_cohort(
        executor,
        FunnelCohortKey {
            source_id: &key.source_id,
            scope: &key.scope_json,
            endpoints: &key.endpoints_json,
            direction: key.direction,
        },
        inputs
            .iter()
            .map(|input| l2_workbench::job::RecoveryFunnelInput {
                node_id: input.node_id,
                session_node_id: input.session_node_id,
            }),
        inputs.len(),
        result,
    )
}

pub(super) fn suffix_inputs(
    context: &RecordDiscoveryContext,
    limits: RecordSchemaProposalLimits,
) -> Result<Option<Vec<RecordFrameInput>>, RecoveryExecutionError> {
    let mut selected_sessions = context
        .inputs
        .chunk_by(|left, right| left.session_node_id == right.session_node_id)
        .peekable();
    let mut selected = Vec::new();
    selected
        .try_reserve_exact(context.inputs.len())
        .map_err(|source| operational("record suffix sample allocation failed", source))?;
    let mut bytes = 0_usize;
    for session in context
        .application_inputs
        .chunk_by(|left, right| left.session_node_id == right.session_node_id)
    {
        let Some(prefix) = selected_sessions.peek() else {
            break;
        };
        if prefix.first().map(|input| input.session_node_id)
            != session.first().map(|input| input.session_node_id)
        {
            continue;
        }
        let count = prefix.len();
        let start = session
            .len()
            .checked_sub(count)
            .ok_or(RecoveryError::InvariantFailure)?;
        for input in session
            .get(start..)
            .ok_or(RecoveryError::InvariantFailure)?
        {
            bytes = bytes
                .checked_add(input.byte_length)
                .ok_or(RecoveryError::InvariantFailure)?;
            if bytes > limits.discovery.record_limits.max_input_bytes {
                return Ok(None);
            }
            selected.push(input.clone());
        }
        selected_sessions.next();
    }
    if selected_sessions.peek().is_some() || selected.len() != context.inputs.len() {
        return Err(RecoveryError::InvariantFailure.into());
    }
    if selected
        .iter()
        .zip(&context.inputs)
        .all(|(left, right)| left.node_id == right.node_id)
    {
        return Ok(None);
    }
    Ok(Some(selected))
}
