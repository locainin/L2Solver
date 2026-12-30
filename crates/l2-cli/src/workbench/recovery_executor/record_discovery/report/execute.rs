use super::super::super::diagnostics::{
    FunnelCohortKey, FunnelSchemaReport, record_funnel_schema_report,
};
use super::super::super::evidence::add_transaction_links;
use super::super::super::{
    Executor, RecoveryCandidateId, RecoveryExecutionError, RecoveryOmission, RecoveryTask,
};
use super::super::analysis::{analyze_strategies, has_survivors, reports as strategy_reports};
use super::super::input::{RecordCohortOrigin, RecordFrameInput};
use super::super::work::cohort_work_bound;
use super::enqueue::frame_node_ids;
use super::format::{
    build_report_body, compact_reports_if_needed, record_report_bytes, report_detail_counts,
};
use super::types::{
    REPORT_KIND, REPORT_VERSION, RecordAnalysis, RecordDiscoveryContext, RecordDiscoveryWorkPlan,
    RecordReportOutput, STATUS_HYPOTHESES_FOUND, STATUS_NO_CANDIDATES, SessionPartition,
    candidate_origins, family_report_origins, invalid_discovery_policy, message_refs, operational,
    partition_inputs,
};
use l2_workbench::{
    evidence::{Case, EvidenceStatus},
    protocol::{RecordSchema, RecordSchemaProposalLimits},
    recovery::{RecoveryError, RecoveryResult},
};
use serde_json::json;

impl Executor<'_> {
    pub(in crate::workbench::recovery_executor) fn run_record_discovery(
        &mut self,
        candidate_id: RecoveryCandidateId,
    ) -> Result<(), RecoveryExecutionError> {
        let proposal_limits = self.policy.record_schema_proposal_limits;
        let work_plan = self.plan_record_discovery_work(candidate_id, proposal_limits)?;
        if !self.charge_work(
            candidate_id,
            &RecoveryTask::RecordDiscovery,
            &work_plan.origins,
            work_plan.requested_work,
        )? {
            return Ok(());
        }
        let mut reports = self.analyze_record_contexts(work_plan.contexts, proposal_limits)?;
        let report_truncated =
            compact_reports_if_needed(&mut reports, self.policy.resources.max_output_bytes)?;
        self.record_report_omissions(&reports, report_truncated);
        let retained_report_bytes = record_report_bytes(&reports)?;
        if !self.check_output(
            candidate_id,
            &RecoveryTask::RecordDiscovery,
            &work_plan.origins,
            retained_report_bytes,
        )? {
            return Ok(());
        }
        let Some(report_nodes) = self.retain_record_reports_or_finish_quota(
            candidate_id,
            &work_plan.origins,
            &mut reports,
        )?
        else {
            return Ok(());
        };
        self.enqueue_retained_report_schemas(&mut reports, &report_nodes)?;
        self.reconcile_indexed_inputs(&reports)?;
        self.defer_suffix_fallbacks(candidate_id, &reports)
    }

    fn plan_record_discovery_work(
        &self,
        candidate_id: RecoveryCandidateId,
        proposal_limits: RecordSchemaProposalLimits,
    ) -> Result<RecordDiscoveryWorkPlan, RecoveryExecutionError> {
        let contexts = self
            .record_discoveries
            .get(&candidate_id)
            .cloned()
            .ok_or(RecoveryError::InvariantFailure)?;
        let first_context = contexts.first().ok_or(RecoveryError::InvariantFailure)?;
        let candidate = self
            .coordinator
            .candidate(candidate_id)
            .ok_or(RecoveryError::UnknownCandidate { id: candidate_id })?;
        let origins = candidate_origins(candidate, first_context)?;
        for context in &contexts {
            if candidate_origins(candidate, context)? != origins {
                return Err(RecoveryError::InvariantFailure.into());
            }
        }
        let mut planned_contexts = Vec::new();
        planned_contexts
            .try_reserve_exact(contexts.len())
            .map_err(|source| operational("record discovery context allocation failed", source))?;
        let mut requested_work = 0_usize;
        for context in contexts {
            let mut partition = partition_inputs(&context.inputs)?;
            partition.paged_training = self.page_training(&context);
            let work_bound_bytes = cohort_work_bound(
                &context.key,
                &context.inputs,
                proposal_limits,
                partition
                    .paged_training
                    .as_ref()
                    .map(super::training::PagedTraining::width),
            )
            .ok_or_else(|| {
                RecoveryExecutionError::InvalidPolicy(
                    "record discovery cohort work bound exceeds this platform's address space"
                        .to_owned(),
                )
            })?;
            requested_work = requested_work
                .checked_add(work_bound_bytes)
                .ok_or_else(|| {
                    RecoveryExecutionError::InvalidPolicy(
                        "merged record discovery work bound overflowed".to_owned(),
                    )
                })?;
            planned_contexts.push((context, partition, work_bound_bytes));
        }
        Ok(RecordDiscoveryWorkPlan {
            contexts: planned_contexts,
            origins,
            requested_work,
        })
    }

    fn analyze_record_contexts(
        &mut self,
        contexts: Vec<(RecordDiscoveryContext, SessionPartition, usize)>,
        proposal_limits: RecordSchemaProposalLimits,
    ) -> Result<Vec<RecordReportOutput>, RecoveryExecutionError> {
        let mut reports = Vec::new();
        reports
            .try_reserve_exact(contexts.len())
            .map_err(|source| operational("record discovery report allocation failed", source))?;
        for (context, partition, work_bound_bytes) in contexts {
            let include_repeated_boundaries =
                !matches!(&context.key.origin, RecordCohortOrigin::TcpMaterialized);
            let mut analysis = self.analyze_record_cohort(
                &context.inputs,
                partition,
                proposal_limits,
                context.omitted_frames > 0,
                include_repeated_boundaries,
            )?;
            let family_reports =
                if matches!(&context.key.origin, RecordCohortOrigin::TcpMaterialized) {
                    self.analyze_message_families(
                        &context,
                        &mut analysis,
                        self.policy.nested_record_limits(),
                    )?
                } else {
                    Vec::new()
                };
            if matches!(
                context.key.origin,
                RecordCohortOrigin::TcpMaterialized | RecordCohortOrigin::Transformed { .. }
            ) {
                self.inspect_indexed_inputs(&context, &context, &mut analysis)?;
            }
            let full_report = build_report_body(&context, &analysis, work_bound_bytes, false)?;
            let bytes = serde_json::to_vec(&full_report).map_err(|source| {
                operational("record discovery report serialization failed", source)
            })?;
            reports.push(RecordReportOutput {
                context,
                bytes,
                analysis,
                work_bound_bytes,
            });
            reports.extend(family_reports);
        }
        Ok(reports)
    }

    fn record_report_omissions(&mut self, reports: &[RecordReportOutput], report_truncated: bool) {
        for report in reports {
            self.record_analysis_omission(&report.context, &report.analysis);
            if report_truncated || report.analysis.family_selection.is_some() {
                let (
                    omitted_input_frames,
                    omitted_schema_proposals,
                    omitted_surviving_schemas,
                    omitted_falsification_details,
                ) = report_detail_counts(&report.analysis, &report.context);
                self.omissions
                    .push(RecoveryOmission::RecordDiscoveryReportDetails {
                        source_id: report.context.key.source_id.clone(),
                        omitted_input_frames,
                        omitted_schema_proposals,
                        omitted_surviving_schemas,
                        omitted_falsification_details,
                    });
            }
        }
    }

    fn retain_record_reports_or_finish_quota(
        &mut self,
        candidate_id: RecoveryCandidateId,
        origins: &[u64],
        reports: &mut [RecordReportOutput],
    ) -> Result<Option<Vec<u64>>, RecoveryExecutionError> {
        match self.retain_record_reports(candidate_id, origins, reports) {
            Ok(node_ids) => Ok(Some(node_ids)),
            Err(error) => {
                self.finish_case_evidence_quota(
                    candidate_id,
                    RecoveryTask::RecordDiscovery,
                    origins,
                    error,
                )?;
                Ok(None)
            }
        }
    }

    fn enqueue_retained_report_schemas(
        &mut self,
        reports: &mut [RecordReportOutput],
        report_nodes: &[u64],
    ) -> Result<(), RecoveryExecutionError> {
        if reports.len() != report_nodes.len() {
            return Err(RecoveryError::InvariantFailure.into());
        }
        let mut schemas_by_report = Vec::new();
        schemas_by_report
            .try_reserve_exact(reports.len())
            .map_err(|source| operational("record schema selection allocation failed", source))?;
        for report in reports.iter() {
            let mut schemas = Vec::<RecordSchema>::new();
            if let Some(strategies) = report.analysis.strategies.as_ref() {
                for strategy in strategy_reports(strategies) {
                    let Some(discovery) = strategy.discovery.as_ref() else {
                        continue;
                    };
                    schemas
                        .try_reserve(discovery.surviving.len())
                        .map_err(|source| {
                            operational("record schema selection allocation failed", source)
                        })?;
                    for hypothesis in &discovery.surviving {
                        if !schemas.contains(&hypothesis.schema) {
                            schemas.push(hypothesis.schema.clone());
                        }
                    }
                }
            }
            schemas_by_report.push(schemas);
        }
        let schema_count = schemas_by_report
            .iter()
            .map(Vec::len)
            .max()
            .unwrap_or_default();
        let mut requests = Vec::new();
        let requested_schemas = schema_count.checked_mul(reports.len()).ok_or_else(|| {
            RecoveryExecutionError::InvalidPolicy("record schema queue size overflowed".to_owned())
        })?;
        requests
            .try_reserve(requested_schemas)
            .map_err(|source| operational("record schema queue allocation failed", source))?;
        for schema_index in 0..schema_count {
            for ((report, report_node), schemas) in
                reports.iter_mut().zip(report_nodes).zip(&schemas_by_report)
            {
                let Some(schema) = schemas.get(schema_index) else {
                    continue;
                };
                self.append_discovered_record_schema(report, *report_node, schema, &mut requests)?;
            }
        }
        self.defer_record_schema_group(requests)
    }

    fn retain_record_reports(
        &mut self,
        candidate_id: RecoveryCandidateId,
        origins: &[u64],
        reports: &mut [RecordReportOutput],
    ) -> Result<Vec<u64>, RecoveryExecutionError> {
        self.record_discovery_context_by_report
            .try_reserve(reports.len())
            .map_err(|source| {
                operational("record discovery report-context allocation failed", source)
            })?;
        // Automatic recovery keeps the typed context for applying the rule
        // Standalone consumers still read the JSON bytes directly
        let export = !self.snapshot_candidates;
        let node_ids = self.case_transaction_and_finish(candidate_id, |case| {
            let mut node_ids = Vec::new();
            node_ids
                .try_reserve_exact(reports.len())
                .map_err(|source| {
                    operational("record discovery report node allocation failed", source)
                })?;
            let mut retained = std::collections::HashMap::new();
            for report in reports.iter_mut() {
                report.retain_indexed_inputs(case, &mut retained)?;
                let details = json!({
                    "representation":"json_blob",
                    "report_schema_version":REPORT_VERSION,
                    "result":report.analysis.result,
                    "search_exhaustive_within_plan":report.analysis.search_exhaustive_within_plan,
                    "report_details_complete":report.analysis.report_details_complete,
                    "input_frame_count":report.context.inputs.len() + report.analysis.partition.borrowed_count(),
                    "source_id":report.context.key.source_id,
                });
                let node_id = if export {
                    case.add_export_receipt_node(REPORT_KIND, &report.bytes, details)?
                } else {
                    case.add_bytes_node(REPORT_KIND, &report.bytes, Vec::new(), details)?
                };
                report.link_origins(case, node_id, origins)?;
                node_ids.push(node_id);
            }
            let result_node = node_ids
                .first()
                .copied()
                .ok_or(RecoveryError::InvariantFailure)?;
            Ok((
                node_ids,
                RecoveryResult::Hypothesis {
                    node_id: result_node,
                },
            ))
        })?;
        if node_ids.len() != reports.len() {
            return Err(RecoveryError::InvariantFailure.into());
        }
        for (node_id, report) in node_ids.iter().copied().zip(reports) {
            self.record_discovery_context_by_report
                .insert(node_id, report.context.clone());
            let key = &report.context.key;
            record_funnel_schema_report(
                self,
                FunnelSchemaReport {
                    key: FunnelCohortKey {
                        source_id: &key.source_id,
                        scope: &key.scope_json,
                        endpoints: &key.endpoints_json,
                        direction: key.direction,
                    },
                    candidate_id,
                    report_node: node_id,
                    result: report.analysis.result,
                    reason: report.analysis.no_candidate_reason,
                    exhaustive: report.analysis.search_exhaustive_within_plan,
                    inputs: &report.context.inputs,
                },
            )?;
        }
        Ok(node_ids)
    }

    fn append_discovered_record_schema(
        &mut self,
        report: &mut RecordReportOutput,
        report_node: u64,
        schema: &RecordSchema,
        requests: &mut Vec<(Vec<u64>, RecordSchema, u64)>,
    ) -> Result<(), RecoveryExecutionError> {
        let context = &report.context;
        let uniform = matches!(context.key.origin, RecordCohortOrigin::TcpMaterialized)
            && report.analysis.family_selection.is_none();
        let indexed = &mut report.analysis.indexed;
        let mut push_group = |frames: &[RecordFrameInput], msg: &'static str| {
            // Never expand a family-selected subset into unrelated siblings
            let indexed_run = uniform
                && !indexed.individual
                && !indexed.incomplete
                && frames.iter().any(|frame| {
                    indexed
                        .runs
                        .iter()
                        .any(|run| run.receipt_node == frame.receipt_node_id)
                });
            let node_ids = if indexed_run {
                if let Some(expanded) = self.full_run_inputs(frames, schema)? {
                    expanded
                } else {
                    // Per-frame parsing preserves a preamble, a malformed sibling
                    // or a short tail that cannot be parsed as one concatenation
                    frame_node_ids(frames, msg)?
                }
            } else {
                frame_node_ids(frames, msg)?
            };
            requests
                .try_reserve(1)
                .map_err(|source| operational("record schema queue allocation failed", source))?;
            requests.push((node_ids, schema.clone(), report_node));
            Ok::<(), RecoveryExecutionError>(())
        };
        if matches!(&context.key.origin, RecordCohortOrigin::Relational { .. }) {
            return push_group(
                &context.application_inputs,
                "relational record session allocation failed",
            );
        }
        for session in context
            .application_inputs
            .chunk_by(|left, right| left.session_node_id == right.session_node_id)
        {
            push_group(session, "record schema session allocation failed")?;
        }
        Ok(())
    }

    pub(super) fn analyze_record_cohort(
        &self,
        inputs: &[RecordFrameInput],
        partition: SessionPartition,
        proposal_limits: RecordSchemaProposalLimits,
        input_budget_partial: bool,
        include_repeated_boundaries: bool,
    ) -> Result<RecordAnalysis, RecoveryExecutionError> {
        let (training_inputs, held_out_inputs) = inputs
            .split_at_checked(partition.training_count)
            .ok_or(RecoveryError::InvariantFailure)?;
        let borrowed = partition.paged_training.as_ref();
        let training = message_refs(self.case, training_inputs, borrowed)?;
        let held_out = message_refs(self.case, held_out_inputs, None)?;
        if training.is_empty() {
            return Ok(RecordAnalysis {
                indexed: super::indexed::IndexedApplication::default(),
                result: STATUS_NO_CANDIDATES,
                search_exhaustive_within_plan: !input_budget_partial,
                report_details_complete: true,
                no_candidate_reason: Some("insufficient_training_messages"),
                strategy_omission: None,
                strategy_not_run_reason: None,
                partition,
                strategies: None,
                family_selection: None,
                family_search: None,
                family_memory: None,
            });
        }
        let strategies = analyze_strategies(
            &training,
            &held_out,
            proposal_limits,
            include_repeated_boundaries,
        )
        .map_err(invalid_discovery_policy)?;
        let strategy_omission = (include_repeated_boundaries
            && strategies.repeated_boundaries.is_none())
        .then_some("repeated_boundaries_not_run_due_to_shared_limits");
        let strategy_not_run_reason = (!include_repeated_boundaries)
            .then_some("repeated_boundaries_not_requested_for_tcp_materialized_frames");
        let search_exhaustive_within_plan = !input_budget_partial
            && strategy_omission.is_none()
            && strategy_reports(&strategies).all(|report| {
                report.proposal.search_exhaustive_within_plan
                    && report
                        .discovery
                        .as_ref()
                        .is_none_or(|discovery| discovery.search_exhaustive_within_plan)
            });
        let result = if has_survivors(&strategies) {
            STATUS_HYPOTHESES_FOUND
        } else {
            STATUS_NO_CANDIDATES
        };
        let report_details_complete = strategy_reports(&strategies).all(|report| {
            report
                .discovery
                .as_ref()
                .is_none_or(|item| item.report_details_complete)
        });
        let no_candidate_reason = if result == STATUS_NO_CANDIDATES {
            if strategy_reports(&strategies).all(|report| report.proposal.candidate_space.is_none())
            {
                Some("no_structural_candidate_space")
            } else {
                Some("no_schema_survived_strict_parsing")
            }
        } else {
            None
        };
        Ok(RecordAnalysis {
            indexed: super::indexed::IndexedApplication::default(),
            result,
            search_exhaustive_within_plan,
            report_details_complete,
            no_candidate_reason,
            strategy_omission,
            strategy_not_run_reason,
            partition,
            strategies: Some(strategies),
            family_selection: None,
            family_search: None,
            family_memory: None,
        })
    }

    fn record_analysis_omission(
        &mut self,
        context: &RecordDiscoveryContext,
        analysis: &RecordAnalysis,
    ) {
        if analysis.search_exhaustive_within_plan && analysis.report_details_complete {
            return;
        }
        let mut omitted_candidates: Option<usize> = Some(0);
        let mut had_count = false;
        let (mut fields, mut pairs, mut lengths, mut survivors, mut falsifications) =
            (0usize, 0usize, 0usize, 0usize, 0usize);
        for report in analysis.strategies.iter().flat_map(strategy_reports) {
            let discovery = report.discovery.as_ref();
            if let Some(count) = discovery
                .and_then(|item| item.unexamined_combinations)
                .or(report.proposal.omitted_schema_combinations)
            {
                omitted_candidates = omitted_candidates.and_then(|total| total.checked_add(count));
                had_count = true;
            }
            fields = fields.saturating_add(report.proposal.omitted_field_checks);
            pairs = pairs.saturating_add(report.proposal.omitted_pair_checks);
            lengths = lengths.saturating_add(report.proposal.omitted_length_checks);
            if let Some(item) = discovery {
                survivors = survivors.saturating_add(item.omitted_survivors);
                falsifications = falsifications.saturating_add(item.omitted_falsification_examples);
            }
        }
        self.omissions
            .push(RecoveryOmission::RecordDiscoveryAnalysis {
                source_id: context.key.source_id.clone(),
                search_exhaustive_within_plan: analysis.search_exhaustive_within_plan,
                report_details_complete: analysis.report_details_complete,
                omitted_candidates: had_count.then_some(omitted_candidates).flatten(),
                omitted_survivors: survivors,
                omitted_falsification_examples: falsifications,
                omitted_field_checks: fields,
                omitted_pair_checks: pairs,
                omitted_length_checks: lengths,
            });
    }
}

impl RecordReportOutput {
    fn link_origins(
        &self,
        case: &mut Case,
        node_id: u64,
        origins: &[u64],
    ) -> Result<(), RecoveryExecutionError> {
        let family_origins = family_report_origins(self)?;
        add_transaction_links(
            case,
            node_id,
            family_origins.as_deref().unwrap_or(origins),
            "record_discovery_input",
            EvidenceStatus::Unresolved,
            "This report analyzes these exact materialized frame inputs",
        )?;
        if let Some(sample) = &self.analysis.partition.paged_training {
            sample.link(case, node_id)?;
        }
        Ok(())
    }
}
