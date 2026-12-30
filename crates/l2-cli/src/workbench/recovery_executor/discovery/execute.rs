use super::state::TransformDiscoveryContext;
use crate::workbench::recovery_executor::{
    Executor, RecoveryCandidateId, RecoveryExecutionError, RecoveryOmission, RecoveryStage,
    RecoveryTask, evidence::case_evidence_quota, frame_queue::TerminalChecks,
    xor_messages::XorDiscoveryOutcome,
};
use l2_workbench::{
    derivation::Recipe,
    evidence::EvidenceError,
    recovery::{
        RecoveryError, RecoveryResource, RecoveryResult,
        proposals::{
            TRANSFORM_PROPOSAL_FORMAT_VERSION, TRANSFORM_PROPOSAL_OPERATION_COUNT,
            TransformProposalBudget, TransformProposalOmissions, TransformProposalReport,
            propose_transforms, propose_transforms_if_eligible, transform_proposal_scan_work_bound,
        },
        regions::{
            RegionCueOrigin, TransformRegionLimits, TransformRegionReport,
            propose_region_transforms, transform_discovery_scan_work_bound,
            transform_region_scan_work_bound,
        },
    },
};
use serde::Serialize;
use serde_json::json;

const REPORT_KIND: &str = "recovery_transform_proposal_report";
const REPORT_VERSION: u16 = TRANSFORM_PROPOSAL_FORMAT_VERSION;

#[derive(Serialize)]
struct TransformProposalReceipt<'a> {
    version: u16,
    input: TransformProposalInput<'a>,
    scan: TransformProposalScan,
    proposal_budget: TransformProposalBudget,
    proposal_report: &'a TransformProposalReport,
    region_report: &'a TransformRegionReport,
    #[serde(flatten)]
    checks: &'a TerminalChecks,
}

#[derive(Serialize)]
struct TransformProposalInput<'a> {
    node_id: u64,
    blob_id: &'a str,
    byte_length: usize,
}

#[derive(Clone, Copy, Serialize)]
struct TransformProposalScan {
    operation_count: usize,
    whole_input_work_bytes: usize,
    region_work_bytes: usize,
    work_bytes_charged: usize,
}

struct TransformProposalAnalysis {
    input_node: u64,
    input_length: usize,
    input_blob_id: String,
    scan: TransformProposalScan,
    proposal_report: TransformProposalReport,
    region_report: TransformRegionReport,
}

impl TransformProposalReceipt<'_> {
    fn details(&self) -> Result<serde_json::Value, RecoveryError> {
        let proposal_report = self.proposal_report;
        let region_report = self.region_report;
        let region_proposal_count = region_report
            .regions
            .iter()
            .map(|region| region.proposal_report.proposals.len())
            .sum::<usize>();
        let region_assessment_count = region_report
            .regions
            .iter()
            .map(|region| region.proposal_report.assessments.len())
            .sum::<usize>();
        let proposal_count = proposal_report.proposals.len() + region_proposal_count;
        let assessment_count = proposal_report.assessments.len() + region_assessment_count;
        let mut details = json!({
                "version":self.version,
                "input_node_id":self.input.node_id,
                "input_blob_id":self.input.blob_id,
                "assessment_count":assessment_count,
                "proposal_count":proposal_count,
                "candidate_omissions":proposal_report.omissions.candidates,
                "report_omissions":proposal_report.omissions.reports,
                "region_count":region_report.regions.len(),
                "region_scan_complete":region_report.coverage.complete,
                "region_omissions":region_report.coverage.omissions
        });
        // A terminal transform has no separate decoding receipt. Publish the
        // original recipe list and indexed output so its bytes remain replayable
        if self.checks.has_outputs() {
            details
                .as_object_mut()
                .ok_or(RecoveryError::InvariantFailure)?
                .insert("representation".into(), json!("json_blob"));
        }
        Ok(details)
    }
}

impl Executor<'_> {
    pub(in crate::workbench::recovery_executor) fn register_transform_discovery_context(
        &mut self,
        candidate_id: RecoveryCandidateId,
        byte_parent: Option<RecoveryCandidateId>,
        input_node: u64,
    ) -> Result<(), RecoveryExecutionError> {
        let context = TransformDiscoveryContext {
            byte_parent,
            input_node,
        };
        let completed = {
            if !self.transform_discoveries.contains_key(&candidate_id) {
                self.transform_discoveries
                    .try_reserve(1)
                    .map_err(|source| RecoveryExecutionError::Operational {
                        stage: RecoveryStage::TransformDiscovery,
                        source: Box::new(source),
                    })?;
            }
            let state = self.transform_discoveries.entry(candidate_id).or_default();
            let inserted = state.contexts.try_insert(context).map_err(|source| {
                RecoveryExecutionError::Operational {
                    stage: RecoveryStage::TransformDiscovery,
                    source: Box::new(source),
                }
            })?;
            if !inserted {
                return Ok(());
            }
            state
                .report_node
                .map(|report_node| (report_node, state.recipes.clone()))
        };
        if let Some((report_node, recipes)) = completed {
            self.enqueue_proposals_for_context(candidate_id, context, report_node, &recipes)?;
        }
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn run_transform_discovery(
        &mut self,
        candidate_id: RecoveryCandidateId,
        input_node: u64,
        input_length: usize,
    ) -> Result<(), RecoveryExecutionError> {
        let omission_count = self.omissions.len();
        let xor_retained =
            match self.discover_xor_messages(candidate_id, input_node, input_length)? {
                XorDiscoveryOutcome::Retained => true,
                XorDiscoveryOutcome::Skipped => false,
                XorDiscoveryOutcome::Exhausted => return Ok(()),
            };
        let xor_complete = self.omissions.len() == omission_count;
        let scan = transform_proposal_scan(input_length)?;
        let scan_limit = self
            .policy
            .transform_exploration
            .max_scan_work_bytes_per_input;
        if scan.work_bytes_charged > scan_limit {
            return self.finish_scan_work_limit(
                candidate_id,
                input_node,
                scan_limit,
                scan.work_bytes_charged,
            );
        }

        let task = RecoveryTask::TransformDiscovery;
        if !self.charge_work(candidate_id, &task, &[input_node], scan.work_bytes_charged)? {
            return Ok(());
        }

        let Some(analysis) = self.assess_transform_input(
            candidate_id,
            input_node,
            input_length,
            scan,
            xor_retained,
        )?
        else {
            // A negative has no eligible candidates. The assessment budget
            // still determines the same number of omitted rejections
            self.record_transform_discovery_omissions(
                input_node,
                TransformProposalOmissions {
                    candidates: 0,
                    reports: TRANSFORM_PROPOSAL_OPERATION_COUNT.saturating_sub(
                        self.policy
                            .transform_exploration
                            .proposal_budget
                            .max_reports,
                    ),
                },
            );
            if xor_complete {
                self.complete_negative_transform_searches = self
                    .complete_negative_transform_searches
                    .checked_add(1)
                    .ok_or(RecoveryError::InvariantFailure)?;
            }
            self.finish(candidate_id, RecoveryResult::Unsupported)?;
            return Ok(());
        };
        self.record_transform_discovery_omissions(input_node, analysis.proposal_report.omissions);
        self.retain_transform_analysis(candidate_id, analysis)
    }

    fn retain_transform_analysis(
        &mut self,
        candidate_id: RecoveryCandidateId,
        analysis: TransformProposalAnalysis,
    ) -> Result<(), RecoveryExecutionError> {
        let TransformProposalAnalysis {
            input_node,
            input_length,
            input_blob_id,
            scan,
            proposal_report,
            region_report,
        } = analysis;
        let checks =
            self.check_frame_proposals(candidate_id, input_node, &proposal_report, &region_report)?;
        let receipt = TransformProposalReceipt {
            checks: &checks,
            version: REPORT_VERSION,
            input: TransformProposalInput {
                node_id: input_node,
                blob_id: &input_blob_id,
                byte_length: input_length,
            },
            scan,
            proposal_budget: self.policy.transform_exploration.proposal_budget,
            proposal_report: &proposal_report,
            region_report: &region_report,
        };
        let report_bytes = serialize_transform_proposal_report(&receipt)?;
        let Some(report_node) = self.retain_transform_proposal_report(
            candidate_id,
            input_node,
            &report_bytes,
            receipt.details()?,
        )?
        else {
            return Ok(());
        };
        let recipes = checks.pending(transform_proposal_recipes(proposal_report, region_report));
        // The report order defines the retained prefix when the shared budget fills
        let recipes = self.admit_proposal_prefix(report_node, input_node, &recipes)?;
        let contexts = {
            let state = self
                .transform_discoveries
                .get_mut(&candidate_id)
                .ok_or(RecoveryError::InvariantFailure)?;
            if state.report_node.replace(report_node).is_some() {
                return Err(RecoveryError::InvariantFailure.into());
            }
            state.recipes.clone_from(&recipes);
            state.contexts.as_slice().to_vec()
        };
        for context in contexts {
            self.enqueue_proposals_for_context(candidate_id, context, report_node, &recipes)?;
        }
        Ok(())
    }

    fn check_frame_proposals(
        &mut self,
        candidate_id: RecoveryCandidateId,
        input: u64,
        whole: &TransformProposalReport,
        regions: &TransformRegionReport,
    ) -> Result<TerminalChecks, RecoveryExecutionError> {
        let state = self
            .transform_discoveries
            .get(&candidate_id)
            .ok_or(RecoveryError::InvariantFailure)?;
        // Only a single exact framing origin admits a proof about its siblings
        let [
            TransformDiscoveryContext {
                byte_parent: Some(parent),
                input_node,
            },
        ] = state.contexts.as_slice()
        else {
            return Ok(TerminalChecks::default());
        };
        if *input_node != input {
            return Ok(TerminalChecks::default());
        }
        let proposals = whole.proposals.iter().chain(
            regions
                .regions
                .iter()
                .flat_map(|region| &region.proposal_report.proposals),
        );
        self.screen_mixed_recipes(
            candidate_id,
            input,
            *parent,
            proposals.map(|proposal| &proposal.recipe),
        )
    }

    fn record_transform_discovery_omissions(
        &mut self,
        input_node: u64,
        omitted: TransformProposalOmissions,
    ) {
        // Region discovery is a bounded supplement to whole-input proposals; its routine scan caps
        // are reported in the retained region report rather than treated as search incompleteness
        if omitted.candidates != 0 || omitted.reports != 0 {
            self.omissions
                .push(RecoveryOmission::TransformDiscoveryAnalysis {
                    input_node_id: input_node,
                    omitted_candidates: omitted.candidates,
                    omitted_reports: omitted.reports,
                });
        }
    }

    fn retain_transform_proposal_report(
        &mut self,
        candidate_id: RecoveryCandidateId,
        input_node: u64,
        report_bytes: &[u8],
        details: serde_json::Value,
    ) -> Result<Option<u64>, RecoveryExecutionError> {
        match self.receipt_node_bytes_and_finish(
            candidate_id,
            REPORT_KIND,
            report_bytes,
            details,
            |node_id| RecoveryResult::Hypothesis { node_id },
        ) {
            Ok(node_id) => Ok(Some(node_id)),
            Err(RecoveryExecutionError::Evidence(error)) => {
                let Some((resource, limit, used)) = case_evidence_quota(self.case, &error) else {
                    return Err(RecoveryExecutionError::Evidence(error));
                };
                let requested = match resource {
                    RecoveryResource::EvidenceEdges => self
                        .coordinator
                        .candidate(candidate_id)
                        .and_then(|candidate| candidate.inputs().first())
                        .ok_or(RecoveryError::InvariantFailure)?
                        .origin_node_ids()
                        .len(),
                    RecoveryResource::EvidenceBlobBytes => report_bytes.len(),
                    RecoveryResource::EvidenceTotalDetailsBytes => match error {
                        EvidenceError::TotalDetailsTooLarge { length, .. } => length,
                        _ => 1,
                    },
                    RecoveryResource::EvidenceBlobs | RecoveryResource::EvidenceNodes => 1,
                    RecoveryResource::EvidenceSourceRanges
                    | RecoveryResource::EvidenceLimitations => 0,
                    _ => return Err(RecoveryExecutionError::Evidence(error)),
                };
                self.finish_resource_exhausted(
                    candidate_id,
                    RecoveryTask::TransformDiscovery,
                    &[input_node],
                    resource,
                    (limit, used, requested),
                )?;
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    fn assess_transform_input(
        &self,
        candidate_id: RecoveryCandidateId,
        input_node: u64,
        input_length: usize,
        scan: TransformProposalScan,
        xor_retained: bool,
    ) -> Result<Option<TransformProposalAnalysis>, RecoveryExecutionError> {
        let input = self.coordinator.input_blob(self.case, candidate_id)?;
        if input.bytes.len() != input_length {
            return Err(RecoveryError::InvariantFailure.into());
        }
        let budget = self.policy.transform_exploration.proposal_budget;
        let region_report = propose_region_transforms(
            &input.bytes,
            &[],
            TransformRegionLimits::for_input(input_length),
            budget,
        );
        // A retained hypothesis, delimiter or incomplete region always needs
        // the whole-input rejection evidence, even when no recipe matched
        let proposal_report = if xor_retained || needs_region_report(&region_report) {
            propose_transforms(&input.bytes, budget)
        } else if let Some(report) = propose_transforms_if_eligible(&input.bytes, budget) {
            report
        } else {
            return Ok(None);
        };
        Ok(Some(TransformProposalAnalysis {
            input_node,
            input_length,
            input_blob_id: input.id.clone(),
            scan,
            proposal_report,
            region_report,
        }))
    }

    fn finish_scan_work_limit(
        &mut self,
        candidate_id: RecoveryCandidateId,
        input_node: u64,
        limit: usize,
        work_bytes: usize,
    ) -> Result<(), RecoveryExecutionError> {
        self.omissions.push(RecoveryOmission::StageWorkLimit {
            task: RecoveryTask::TransformDiscovery,
            input_node_ids: vec![input_node],
            limit,
            work_bytes,
        });
        self.finish(candidate_id, RecoveryResult::Omitted)
    }
}

fn serialize_transform_proposal_report(
    receipt: &TransformProposalReceipt<'_>,
) -> Result<Vec<u8>, RecoveryExecutionError> {
    serde_json::to_vec(receipt).map_err(|source| RecoveryExecutionError::Operational {
        stage: RecoveryStage::TransformDiscovery,
        source: Box::new(source),
    })
}

fn transform_proposal_scan(
    input_length: usize,
) -> Result<TransformProposalScan, RecoveryExecutionError> {
    let whole_input_work_bytes =
        transform_proposal_scan_work_bound(input_length).ok_or_else(|| {
            RecoveryExecutionError::InvalidPolicy(
                "transform proposal scan work cannot be represented".to_owned(),
            )
        })?;
    let region_limits = TransformRegionLimits::for_input(input_length);
    let region_work_bytes = transform_region_scan_work_bound(region_limits).ok_or_else(|| {
        RecoveryExecutionError::InvalidPolicy(
            "transform region scan work cannot be represented".to_owned(),
        )
    })?;
    let work_bytes_charged =
        transform_discovery_scan_work_bound(input_length).ok_or_else(|| {
            RecoveryExecutionError::InvalidPolicy(
                "combined transform scan work cannot be represented".to_owned(),
            )
        })?;
    Ok(TransformProposalScan {
        operation_count: TRANSFORM_PROPOSAL_OPERATION_COUNT,
        whole_input_work_bytes,
        region_work_bytes,
        work_bytes_charged,
    })
}

fn transform_proposal_recipes(
    proposal_report: TransformProposalReport,
    region_report: TransformRegionReport,
) -> Vec<Recipe> {
    let mut recipes = proposal_report
        .proposals
        .into_iter()
        .map(|proposal| proposal.recipe)
        .collect::<Vec<_>>();
    for region in region_report.regions {
        recipes.extend(
            region
                .proposal_report
                .proposals
                .into_iter()
                .map(|proposal| proposal.recipe),
        );
    }
    recipes
}

fn needs_region_report(region_report: &TransformRegionReport) -> bool {
    let region_has_proposals = region_report
        .regions
        .iter()
        .any(|region| !region.proposal_report.proposals.is_empty());
    let region_is_incomplete = !region_report.coverage.complete
        || region_report
            .regions
            .iter()
            .any(|region| region.proposal_report.omissions.candidates != 0);
    // Preserve assessments selected by structural or delimiter cues for review
    let has_reportable_region = region_report.regions.iter().any(|region| {
        region
            .cue_origins
            .iter()
            .any(|origin| !matches!(origin, RegionCueOrigin::EncodingRun))
    });
    region_has_proposals || region_is_incomplete || has_reportable_region
}
