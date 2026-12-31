use super::format::build_bounded_framing_report;
use crate::workbench::recovery_executor::{
    Executor, RecoveryCandidateId, RecoveryExecutionError, RecoveryOmission, RecoveryStage,
    RecoveryTask,
    case_scan::{ScanAdmission, case_scan_work_bounds, preflight_scan},
    derived_discovery::DerivedFramingCohort,
    diagnostics::{
        FunnelCohortKey, record_cohort_enqueue, record_cohort_omission, register_funnel_cohort,
    },
    evidence::case_evidence_quota,
    framing_discovery::{
        input::{
            FramingCohortKey, FramingDiscoveryPlan, FramingInput, HttpChunkLimit, collect_plan,
            range_covered_by_native_messages,
        },
        scan_work,
        work::work_bound,
    },
    relational::{RawRelationalRunInput, RelationalLane},
};
use l2_workbench::{
    evidence::{Case, EvidenceError},
    job::{RecoveryFunnelInput, RecoveryTransitionStage},
    protocol::{
        ByteRange as StreamRange, ByteRunSample, Direction, FramingBootstrapExecution,
        FramingBootstrapReport, ProtocolError, ProtocolLimits,
        bootstrap_framing_with_execution_plan,
    },
    recovery::{
        BudgetCheck, EnqueueOutcome, RecoveryCandidate, RecoveryError, RecoveryInput,
        RecoveryResource, RecoveryResult, proposals::TRANSFORM_PROPOSAL_OPERATION_COUNT,
    },
};
use serde_json::json;
use std::sync::Arc;

const REPORT_KIND: &str = "recovery_framing_discovery_report";

enum NativeProtocol {
    Http,
    HttpChunkLimit(HttpChunkLimit),
    Smtp,
}

impl NativeProtocol {
    fn record(self, fields: &mut serde_json::Map<String, serde_json::Value>) {
        let name = match self {
            Self::Http => "fast_native_http",
            Self::Smtp => "fast_native_smtp",
            Self::HttpChunkLimit(limit) => {
                fields.insert("http_chunk_limit".into(), json!(limit));
                "fast_http_chunk_limit"
            }
        };
        fields.insert("framing_policy".into(), json!(name));
        fields.insert("speculative_wire_framing".into(), json!("excluded"));
    }
}

impl Executor<'_> {
    fn framing_discovery_snapshot(
        &mut self,
        limits: ProtocolLimits,
    ) -> Result<Option<(Arc<FramingDiscoveryPlan>, usize)>, RecoveryExecutionError> {
        let Some(snapshot) = self.policy.framing_discovery_plan.as_ref() else {
            let scan_bound = case_scan_work_bounds(self.case)?.framing;
            let remaining = self.coordinator.remaining_work_bytes();
            let admission = preflight_scan(scan_bound, remaining, || {
                let plan = collect_plan(self.case, limits)?;
                let work = scan_work(&plan);
                Ok((Arc::new(plan), work))
            })?;
            return match admission {
                ScanAdmission::Scanned { value, work } => {
                    // Keep the exact scan result available to later source-frame admission
                    self.policy.framing_discovery_plan = Some(Arc::clone(&value));
                    Ok(Some((value, work)))
                }
                ScanAdmission::Exhausted { requested } => {
                    self.omit_case_scan_exhausted(requested);
                    Ok(None)
                }
            };
        };
        if !snapshot.matches_case(self.case)? {
            return Err(RecoveryExecutionError::InvalidPolicy(
                "framing discovery policy snapshot no longer matches the Case".to_owned(),
            ));
        }
        Ok(Some((Arc::clone(snapshot), scan_work(snapshot))))
    }

    pub(in crate::workbench::recovery_executor) fn enqueue_framing_discovery_if_enabled(
        &mut self,
    ) -> Result<(), RecoveryExecutionError> {
        let transforms_have_transport_input = self.plan.discover_transforms
            && self
                .case
                .nodes()
                .iter()
                .any(|node| node.kind == "tcp_byte_run");
        // Optional relational discovery must not spend byte-analysis work on unrelated file inputs
        if self.plan.discover_framing || transforms_have_transport_input {
            self.enqueue_framing_discovery()?;
        }
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn enqueue_framing_discovery(
        &mut self,
    ) -> Result<(), RecoveryExecutionError> {
        let limits = ProtocolLimits::default();
        let Some((plan, scan_work)) = self.framing_discovery_snapshot(limits)? else {
            return Ok(());
        };
        self.seed_derived_tcp_contexts(&plan)?;
        let enqueue_discovery = self.charge_case_scan_work(scan_work);
        if enqueue_discovery {
            if self.plan.discover_transforms {
                for (cohort_key, inputs) in &plan.cohorts {
                    let mut raw_runs = Vec::new();
                    raw_runs.try_reserve_exact(inputs.len()).map_err(|source| {
                        RecoveryExecutionError::Operational {
                            stage: RecoveryStage::TransformDiscovery,
                            source: Box::new(source),
                        }
                    })?;
                    raw_runs.extend(inputs.iter().map(|input| RawRelationalRunInput {
                        node_id: input.node_id,
                        episode_node_id: input.episode_node_id,
                        direction_node_id: input.direction_node_id,
                        session_order: input.session_order,
                        stream_offset: input.stream_offset,
                        // A captured prefix can hold an exact artifact without a closing TCP packet
                        start_known: input.start_known,
                    }));
                    self.collect_relational_raw_runs(
                        &cohort_key.source_id,
                        &cohort_key.scope,
                        cohort_key.direction,
                        &raw_runs,
                        &plan,
                    )?;
                }
                // Raw streams are tested before framing hypotheses create graph outputs
                self.flush_relational_cohorts(RelationalLane::Normal)?;
            }
            if self.plan.discover_framing {
                self.enqueue_framing_cohorts(&plan)?;
            }
        }
        for (source_id, omission) in &plan.omissions {
            for (reason, count) in &omission.counts {
                let input_node_id = omission
                    .example
                    .as_ref()
                    .and_then(|(id, example_reason)| (example_reason == reason).then_some(*id));
                record_cohort_omission(
                    self,
                    RecoveryTransitionStage::Framing,
                    source_id.as_deref(),
                    input_node_id,
                    *count,
                    reason,
                )?;
            }
            if omission.total > 0 {
                self.omissions
                    .push(RecoveryOmission::FramingDiscoveryInputs {
                        source_id: source_id.clone(),
                        omitted_runs: omission.total,
                        reason_counts: omission.counts.clone(),
                    });
            }
        }
        Ok(())
    }

    fn charge_case_scan_work(&mut self, requested: usize) -> bool {
        match self.coordinator.charge_case_work(requested) {
            BudgetCheck::WithinBudget => true,
            BudgetCheck::Exhausted {
                resource,
                limit,
                used,
                requested,
            } => {
                self.omissions.push(RecoveryOmission::ResourceExhausted {
                    task: RecoveryTask::FramingDiscovery,
                    input_node_ids: Vec::new(),
                    resource,
                    limit,
                    used,
                    requested,
                });
                false
            }
        }
    }

    fn omit_case_scan_exhausted(&mut self, requested: usize) {
        self.omissions.push(RecoveryOmission::ResourceExhausted {
            task: RecoveryTask::FramingDiscovery,
            input_node_ids: Vec::new(),
            resource: RecoveryResource::WorkBytes,
            limit: self.policy.resources.max_work_bytes,
            used: self.coordinator.work_bytes_charged(),
            requested,
        });
    }

    fn enqueue_framing_cohorts(
        &mut self,
        plan: &FramingDiscoveryPlan,
    ) -> Result<(), RecoveryExecutionError> {
        let task = RecoveryTask::FramingDiscovery;
        for (cohort_key, inputs) in &plan.cohorts {
            if inputs.is_empty() {
                continue;
            }
            let node_ids = inputs.iter().map(|input| input.node_id).collect::<Vec<_>>();
            let result = self
                .coordinator
                .enqueue_nodes(self.case, &node_ids, task.clone())?;
            let candidate_id = match &result {
                EnqueueOutcome::Queued(id)
                | EnqueueOutcome::Merged(id)
                | EnqueueOutcome::MergedNeedsContext(id)
                | EnqueueOutcome::CycleSkipped { candidate_id: id } => Some(*id),
                EnqueueOutcome::ResourceExhausted { .. } => None,
            };
            self.record_enqueue(result, &task, &node_ids)?;
            record_cohort_enqueue(
                self,
                RecoveryTransitionStage::Framing,
                &cohort_key.source_id,
                &node_ids,
                result,
            )?;
            register_framing_funnel(self, cohort_key, inputs, result)?;
            if let Some(candidate_id) = candidate_id {
                self.framing_discoveries.insert(
                    candidate_id,
                    FramingDiscoveryContext {
                        source_id: cohort_key.source_id.clone(),
                        scope: cohort_key.scope.clone(),
                        endpoint_pair: cohort_key.endpoint_pair.clone(),
                        direction: cohort_key.direction,
                        native_http_coverage_receipts: inputs
                            .iter()
                            .filter_map(|input| {
                                let coverage =
                                    plan.native_http_coverage_by_run().get(&input.node_id)?;
                                if coverage.message_ranges.is_empty() {
                                    return None;
                                }
                                let full_run = StreamRange {
                                    start: 0,
                                    end: input.byte_length,
                                };
                                Some(NativeHttpCoverageReceipt {
                                    input_run_node_id: input.node_id,
                                    application_checks_node_id: coverage.application_checks_node_id,
                                    message_candidate_node_ids: coverage
                                        .message_candidate_node_ids
                                        .clone(),
                                    fully_covers_observed_run: range_covered_by_native_messages(
                                        full_run,
                                        &coverage.message_ranges,
                                    ),
                                })
                            })
                            .collect(),
                        inputs: inputs.clone(),
                        parents: vec![None; inputs.len()],
                        ancestry_id: None,
                    },
                );
            }
        }
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn enqueue_derived_framing_discovery(
        &mut self,
        cohort: DerivedFramingCohort,
    ) -> Result<(), RecoveryExecutionError> {
        let task = RecoveryTask::FramingDiscovery;
        if cohort.inputs.is_empty() || cohort.inputs.len() != cohort.parents.len() {
            return Err(RecoveryError::InvariantFailure.into());
        }
        let mut parent_child_pairs = Vec::new();
        let mut node_ids = Vec::new();
        parent_child_pairs
            .try_reserve_exact(cohort.inputs.len())
            .map_err(framing_operational)?;
        node_ids
            .try_reserve_exact(cohort.inputs.len())
            .map_err(framing_operational)?;
        parent_child_pairs.extend(
            cohort
                .parents
                .iter()
                .copied()
                .zip(cohort.inputs.iter().map(|input| input.node_id)),
        );
        node_ids.extend(cohort.inputs.iter().map(|input| input.node_id));
        let result =
            self.coordinator
                .enqueue_derived_many(self.case, &parent_child_pairs, task.clone())?;
        let candidate_id = match &result {
            EnqueueOutcome::Queued(id)
            | EnqueueOutcome::Merged(id)
            | EnqueueOutcome::MergedNeedsContext(id) => Some(*id),
            EnqueueOutcome::CycleSkipped { .. } | EnqueueOutcome::ResourceExhausted { .. } => None,
        };
        self.record_enqueue(result, &task, &node_ids)?;
        if let Some(candidate_id) = candidate_id {
            self.framing_discoveries.insert(
                candidate_id,
                FramingDiscoveryContext {
                    source_id: cohort.key.source_id,
                    scope: cohort.key.scope,
                    endpoint_pair: cohort.key.endpoint_pair,
                    direction: cohort.key.direction,
                    native_http_coverage_receipts: Vec::new(),
                    parents: cohort.parents.into_iter().map(Some).collect(),
                    inputs: cohort.inputs,
                    ancestry_id: Some(cohort.ancestry_id),
                },
            );
        }
        Ok(())
    }

    // An explicit interpretation needs the regular search even for a validated archive
    const fn allow_native_framing(&self) -> bool {
        self.policy.prefer_native_framing
            && self.plan.recipes.is_empty()
            && self.plan.framings.is_empty()
            && self.plan.record_schemas.is_empty()
    }

    pub(in crate::workbench::recovery_executor) fn run_framing_discovery(
        &mut self,
        candidate_id: RecoveryCandidateId,
    ) -> Result<(), RecoveryExecutionError> {
        let context = self
            .framing_discoveries
            .get(&candidate_id)
            .cloned()
            .ok_or(RecoveryError::InvariantFailure)?;
        if context.inputs.len() != context.parents.len() {
            return Err(RecoveryError::InvariantFailure.into());
        }
        let candidate = self
            .coordinator
            .candidate(candidate_id)
            .cloned()
            .ok_or(RecoveryError::UnknownCandidate { id: candidate_id })?;
        let origins = candidate_origins(&candidate, &context)?;
        let limits = ProtocolLimits::default();
        let requested_work = work_bound(&context.inputs, limits).ok_or_else(|| {
            RecoveryExecutionError::InvalidPolicy(
                "framing discovery work bound exceeds this platform's address space".to_owned(),
            )
        })?;
        if !self.charge_work(
            candidate_id,
            &RecoveryTask::FramingDiscovery,
            &origins,
            requested_work,
        )? {
            return Ok(());
        }
        let native = if self.allow_native_framing() {
            if self.try_tar(candidate_id, &origins, &context)? {
                return Ok(());
            }
            self.native_protocol(&context)
        } else {
            None
        };
        let bootstrap = if native.is_some() {
            None
        } else {
            run_bootstrap(self.case, &context.inputs, limits)?
        };
        let negatives = self.short_frame_negatives(&candidate, &context, bootstrap.as_ref())?;
        let report_node = self.retain_framing_report(
            candidate_id,
            &context,
            &origins,
            requested_work,
            native,
            bootstrap
                .as_ref()
                .map(|execution| (execution, negatives.as_ref())),
        )?;
        if let (Some(report_node), Some(execution)) = (report_node, bootstrap.as_ref()) {
            for (input, parent) in context.inputs.iter().zip(&context.parents) {
                for rule in &execution.execution_plan.surviving_hypotheses {
                    if negatives.as_ref().is_some_and(|pass| match rule {
                        l2_workbench::protocol::FramingKind::FixedSize { bytes: 1 } => true,
                        l2_workbench::protocol::FramingKind::FixedSize { bytes: 2 } => {
                            pass.pair_frames.is_some()
                        }
                        _ => false,
                    }) {
                        continue;
                    }
                    if let Some(parent) = parent {
                        self.enqueue_discovered_framing_derived(
                            *parent,
                            input.node_id,
                            rule,
                            report_node,
                        )?;
                    } else {
                        self.enqueue_discovered_framing(input.node_id, rule, report_node)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn short_frame_negatives(
        &mut self,
        candidate: &RecoveryCandidate,
        context: &FramingDiscoveryContext,
        bootstrap: Option<&FramingBootstrapExecution>,
    ) -> Result<Option<crate::recovery_ledger::ByteNegatives>, RecoveryExecutionError> {
        let byte_rule = l2_workbench::protocol::FramingKind::FixedSize { bytes: 1 };
        let pair_rule = l2_workbench::protocol::FramingKind::FixedSize { bytes: 2 };
        // Learning requires two disjoint fields plus payload. Pairs additionally
        // feed a cross-session check, so prove that the frozen transport plan
        // has only one episode before grouping any of them
        let pairs = bootstrap
            .is_some_and(|e| e.execution_plan.surviving_hypotheses.contains(&pair_rule))
            && self
                .policy
                .framing_discovery_plan
                .as_ref()
                .is_some_and(|plan| {
                    let mut inputs = plan.cohorts.values().flatten();
                    inputs.next().is_some_and(|first| {
                        inputs.all(|input| input.episode_node_id == first.episode_node_id)
                    })
                });
        // Preserve other widths and any positive or uncertain screening results
        if (pairs || context.inputs.len() >= 2)
            && context.parents.iter().all(Option::is_some)
            && bootstrap
                .as_ref()
                .is_some_and(|e| e.execution_plan.surviving_hypotheses.contains(&byte_rule))
        {
            let proof = self.check_decoded_bytes(candidate, pairs)?;
            if pairs && proof.is_none() && context.inputs.len() >= 2 {
                self.check_decoded_bytes(candidate, false)
            } else {
                Ok(proof)
            }
        } else {
            Ok(None)
        }
    }

    fn proposals_per_frame(&self) -> usize {
        if !self.plan.discover_transforms {
            return 0;
        }
        self.policy
            .transform_exploration
            .proposal_budget
            .max_candidates
            .min(TRANSFORM_PROPOSAL_OPERATION_COUNT)
    }

    fn native_protocol(&self, context: &FramingDiscoveryContext) -> Option<NativeProtocol> {
        if context.inputs.is_empty()
            || context.parents.iter().any(Option::is_some)
            || context.inputs.iter().any(|run| !run.start_known)
        {
            return None;
        }
        // Receipts are built in input order, omitting runs without HTTP evidence
        let http = &context.native_http_coverage_receipts;
        if http.len() == context.inputs.len()
            && http.iter().zip(&context.inputs).all(|(receipt, run)| {
                receipt.input_run_node_id == run.node_id && receipt.fully_covers_observed_run
            })
        {
            return Some(NativeProtocol::Http);
        }
        // Never narrow a shared cohort on the strength of one response
        if let [run] = context.inputs.as_slice()
            && let Some(plan) = &self.policy.framing_discovery_plan
            && let Some(limit) = plan.http_chunk_limits.get(&run.node_id)
        {
            return Some(NativeProtocol::HttpChunkLimit(*limit));
        }
        if context.inputs.iter().all(|run| {
            self.case.blob(&run.blob_id).is_some_and(|blob| {
                blob.bytes.len() == run.byte_length && super::smtp::complete(&blob.bytes)
            })
        }) {
            return Some(NativeProtocol::Smtp);
        }
        None
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Serializes, validates, charges, and retains one framing report node with its selection cache registration"
    )]
    fn retain_framing_report(
        &mut self,
        candidate_id: RecoveryCandidateId,
        context: &FramingDiscoveryContext,
        origins: &[u64],
        requested_work: usize,
        native: Option<NativeProtocol>,
        analysis: Option<(
            &FramingBootstrapExecution,
            Option<&crate::recovery_ledger::ByteNegatives>,
        )>,
    ) -> Result<Option<u64>, RecoveryExecutionError> {
        let limits = ProtocolLimits::default();
        let execution = analysis.map(|(execution, _)| execution);
        let bootstrap = execution.map(|execution| &execution.report);
        let (report_bytes, report_truncated) = build_bounded_framing_report(
            context,
            &context.inputs,
            requested_work,
            limits,
            bootstrap,
            limits.max_report_bytes,
        )?;
        self.record_framing_report_omissions(context, bootstrap, report_truncated)?;
        if !self.check_output(
            candidate_id,
            &RecoveryTask::FramingDiscovery,
            origins,
            report_bytes.len(),
        )? {
            return Ok(None);
        }
        let mut details = json!({
            "case_scope": "current_case",
            "source_id": context.source_id,
            "input_run_count": context.inputs.len(),
            "report_bytes": report_bytes.len(),
        });
        let fields = details
            .as_object_mut()
            .ok_or(RecoveryError::InvariantFailure)?;
        if let Some(policy) = native {
            policy.record(fields);
        }
        if let Some((_, Some(negatives))) = analysis {
            fields.insert("single_byte_negatives".into(), json!(negatives));
        }
        if let Some(execution) = execution
            && let Some(share) =
                crate::workbench::framing_materialize::PreparedFraming::cohort_limit(
                    self.case,
                    &context.inputs.iter().map(|input| input.byte_length),
                    &execution.execution_plan.surviving_hypotheses,
                    self.framing_discoveries.len(),
                    self.proposals_per_frame(),
                )
        {
            fields.insert("fixed_frame_share".into(), json!(share));
        }
        let report_node = match self.receipt_node_bytes_and_finish(
            candidate_id,
            REPORT_KIND,
            &report_bytes,
            details,
            |node_id| RecoveryResult::Hypothesis { node_id },
        ) {
            Ok(node_id) => node_id,
            Err(RecoveryExecutionError::Evidence(error)) => {
                let Some((resource, limit, used)) = case_evidence_quota(self.case, &error) else {
                    return Err(RecoveryExecutionError::Evidence(error));
                };
                let requested = match resource {
                    RecoveryResource::EvidenceEdges => origins.len(),
                    RecoveryResource::EvidenceBlobBytes => report_bytes.len(),
                    RecoveryResource::EvidenceTotalDetailsBytes => match error {
                        EvidenceError::TotalDetailsTooLarge { length, .. } => length,
                        _ => 1,
                    },
                    _ => 1,
                };
                self.finish_resource_exhausted(
                    candidate_id,
                    RecoveryTask::FramingDiscovery,
                    origins,
                    resource,
                    (limit, used, requested),
                )?;
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        if !context.source_id.is_empty()
            && let Some(blob_id) = self
                .case
                .node(report_node)
                .and_then(|node| node.blob.as_deref())
                .map(str::to_owned)
        {
            // This report was just serialized with version 1 and current_case scope
            self.frame_queue.selection.mark_verified(&blob_id);
        }
        Ok(Some(report_node))
    }

    fn record_framing_report_omissions(
        &mut self,
        context: &FramingDiscoveryContext,
        bootstrap: Option<&FramingBootstrapReport>,
        report_truncated: bool,
    ) -> Result<(), RecoveryExecutionError> {
        if report_truncated {
            self.omissions
                .push(RecoveryOmission::FramingDiscoveryReportDetails {
                    source_id: context.source_id.clone(),
                    omitted_input_runs: context.inputs.len(),
                    omitted_hypotheses: bootstrap.map_or(0, |report| report.hypotheses.len()),
                });
        }
        let Some(bootstrap) = bootstrap.filter(|report| {
            !report.search_exhaustive_within_plan || !report.report_details_complete
        }) else {
            return Ok(());
        };
        let detail_incomplete_runs = bootstrap
            .discovery
            .iter()
            .chain(&bootstrap.holdout)
            .filter(|run| !run.boundaries.report_details_complete)
            .count();
        let omitted_frame_examples = bootstrap
            .discovery
            .iter()
            .chain(&bootstrap.holdout)
            .flat_map(|run| &run.boundaries.candidates)
            .try_fold(0_usize, |total, candidate| {
                total.checked_add(candidate.omitted_frames)
            })
            .ok_or_else(|| RecoveryExecutionError::Operational {
                stage: RecoveryStage::FramingDiscovery,
                source: "omitted framing frame examples exceed this platform's address space"
                    .into(),
            })?;
        self.omissions
            .push(RecoveryOmission::FramingDiscoveryAnalysis {
                source_id: context.source_id.clone(),
                search_exhaustive_within_plan: bootstrap.search_exhaustive_within_plan,
                report_details_complete: bootstrap.report_details_complete,
                omitted_candidates: bootstrap.omitted_candidates,
                omitted_hypothesis_details: bootstrap.omitted_hypothesis_details,
                omitted_candidate_details: bootstrap.omitted_candidate_details,
                omitted_alias_candidates: bootstrap.omitted_alias_candidates,
                detail_incomplete_runs,
                omitted_frame_examples,
            });
        Ok(())
    }
}

fn register_framing_funnel(
    executor: &Executor<'_>,
    key: &FramingCohortKey,
    inputs: &[FramingInput],
    result: EnqueueOutcome,
) -> Result<(), RecoveryExecutionError> {
    register_funnel_cohort(
        executor,
        FunnelCohortKey {
            source_id: &key.source_id,
            scope: &key.scope,
            endpoints: &key.endpoint_pair,
            direction: key.direction,
        },
        inputs.iter().map(|input| RecoveryFunnelInput {
            node_id: input.node_id,
            session_node_id: input.episode_node_id,
        }),
        inputs.len(),
        result,
    )
}

pub(super) fn framing_operational(
    source: impl std::error::Error + Send + Sync + 'static,
) -> RecoveryExecutionError {
    RecoveryExecutionError::Operational {
        stage: RecoveryStage::FramingDiscovery,
        source: Box::new(source),
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor) struct FramingDiscoveryContext {
    pub(super) source_id: String,
    pub(super) scope: String,
    pub(super) endpoint_pair: String,
    pub(super) direction: Direction,
    pub(super) native_http_coverage_receipts: Vec<NativeHttpCoverageReceipt>,
    pub(super) inputs: Vec<FramingInput>,
    pub(super) parents: Vec<Option<RecoveryCandidateId>>,
    pub(super) ancestry_id: Option<String>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct NativeHttpCoverageReceipt {
    pub(super) input_run_node_id: u64,
    pub(super) application_checks_node_id: u64,
    pub(super) message_candidate_node_ids: Vec<u64>,
    pub(super) fully_covers_observed_run: bool,
}

fn candidate_origins(
    candidate: &RecoveryCandidate,
    context: &FramingDiscoveryContext,
) -> Result<Vec<u64>, RecoveryExecutionError> {
    let mut origins = candidate
        .inputs()
        .iter()
        .flat_map(RecoveryInput::origin_node_ids)
        .copied()
        .collect::<Vec<_>>();
    origins.sort_unstable();
    origins.dedup();
    let mut expected = context
        .inputs
        .iter()
        .map(|input| input.node_id)
        .collect::<Vec<_>>();
    expected.sort_unstable();
    if origins != expected {
        return Err(RecoveryError::InvariantFailure.into());
    }
    Ok(origins)
}

fn run_bootstrap(
    case: &Case,
    inputs: &[FramingInput],
    limits: ProtocolLimits,
) -> Result<Option<FramingBootstrapExecution>, RecoveryExecutionError> {
    let runs = inputs
        .iter()
        .map(|input| {
            let blob = case
                .blob(&input.blob_id)
                .ok_or(RecoveryError::InvariantFailure)?;
            if blob.bytes.len() != input.byte_length {
                return Err(RecoveryError::InvariantFailure.into());
            }
            Ok(ByteRunSample {
                sample: input.node_id,
                context: Some(input.context.clone()),
                bytes: blob.bytes.as_slice(),
            })
        })
        .collect::<Result<Vec<_>, RecoveryExecutionError>>()?;
    match bootstrap_framing_with_execution_plan(&runs, limits) {
        Ok(execution) => Ok(Some(execution)),
        Err(ProtocolError::NoFramingCandidates) => Ok(None),
        Err(source) => Err(framing_operational(source)),
    }
}
