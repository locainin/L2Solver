use super::super::framing_materialize::{self, FramingSelectionBasis, PreparedFraming};
use super::derived_discovery::MaterializedFrameRegistration;
use super::evidence::{add_transaction_edge, add_transaction_links};
use super::{
    DERIVED_REASON, Executor, RecoveryCandidateId, RecoveryExecutionError, RecoveryOmission,
    RecoveryStage, RecoveryTask,
};
use l2_workbench::{
    carrier::discovery::DiscoveryError,
    evidence::{EvidenceError, EvidenceStatus, Node},
    protocol::FramingKind,
    recovery::{RecoveryResource, RecoveryResult},
};
use std::error::Error;

// Both the dispatch queue and derived-context registration must agree
// about which materialized frames have no additional child work
pub(super) fn skip_screened_frame(frame: &Node) -> bool {
    frame
        .details
        .get("content_negative")
        .is_some_and(|field| field == true)
        || frame.details.get("omitted_region_bytes").is_some()
        || frame.details.get("omitted_regions").is_some()
}

impl Executor<'_> {
    pub(super) fn run_framing(
        &mut self,
        candidate_id: RecoveryCandidateId,
        input_node: u64,
        origins: &[u64],
        rule: &FramingKind,
        basis: FramingSelectionBasis,
    ) -> Result<(), RecoveryExecutionError> {
        let input_kind = self.node_kind(input_node)?.to_owned();
        let derived_input =
            input_kind == "decoding_output" && self.derived_discovery.has_context(input_node);
        if input_kind != "tcp_byte_run" && !derived_input {
            return self.finish(candidate_id, RecoveryResult::Unsupported);
        }
        let Some(mut prepared) =
            self.prepare_framing(candidate_id, input_node, origins, rule, basis)?
        else {
            return Ok(());
        };
        let partition = prepared.deferred_partition();
        // Caller recipes and explicit schemas require every original child.
        // Contextual streams preserve every potentially useful child transform
        let screened = matches!(basis, FramingSelectionBasis::Discovered { .. })
            && matches!(
                rule,
                FramingKind::Delimiter { .. } | FramingKind::LengthPrefix { .. }
            )
            && self.plan.discover_transforms
            && self.plan.recipes.is_empty()
            && self.plan.record_schemas.is_empty()
            && self.screen_materialized(candidate_id, &mut prepared, rule, derived_input)?;
        let mut materialized = match self.commit_framing(candidate_id, origins, prepared) {
            Ok(materialized) => materialized,
            Err(error) => {
                return self.finish_case_evidence_quota(
                    candidate_id,
                    RecoveryTask::MaterializeFraming(rule.clone()),
                    origins,
                    error,
                );
            }
        };
        if let Some((width, deferred)) = partition {
            self.frame_queue.push(
                candidate_id,
                input_node,
                materialized.2,
                width,
                materialized.0.len(),
                deferred,
            )?;
        }
        if derived_input && !materialized.0.is_empty() {
            self.register_derived_frames(
                candidate_id,
                input_node,
                materialized.2,
                &materialized.0,
                rule,
            )?;
        }
        if screened {
            self.forward_screened_frames(materialized.2, &mut materialized.0);
        }
        self.enqueue_framed_children(candidate_id, &materialized.0, materialized.1)
    }

    // Promoted indexed hits and eager frames share the same ancestry and
    // record context. Register before dispatching any child operations
    pub(super) fn register_derived_frames(
        &mut self,
        parent: RecoveryCandidateId,
        input_node: u64,
        receipt_node: u64,
        frame_node_ids: &[u64],
        rule: &FramingKind,
    ) -> Result<(), RecoveryExecutionError> {
        self.derived_discovery.register_materialized_frames(
            self.case,
            MaterializedFrameRegistration {
                input_node,
                receipt_node,
                frame_node_ids,
                rule,
                parent,
                discover_records: self.plan.discover_records,
                maximum_contexts: self.policy.resources.max_context_aliases,
            },
        )?;
        self.derived_discovery
            .flush_omissions(&mut self.omissions)?;
        Ok(())
    }

    fn forward_screened_frames(&mut self, receipt_node: u64, frames: &mut Vec<u64>) {
        // Every original and its mapping stays in the Case, even when content
        // checks have ended with a precise region omission instead of a hit
        let end_frame = frames.len();
        let mut inconclusive = 0;
        frames.retain(|id| {
            let Some(frame) = self.case.node(*id) else {
                return true;
            };
            if !skip_screened_frame(frame) {
                return true;
            }
            if frame
                .details
                .get("content_negative")
                .is_some_and(|field| field == false)
            {
                inconclusive += 1;
            }
            false
        });
        if inconclusive != 0 {
            self.omissions.push(RecoveryOmission::FrameTransformLimit {
                receipt_node,
                first_frame: 0,
                end_frame,
                inconclusive,
            });
        }
    }

    fn reject_framing_mapping(
        &mut self,
        candidate_id: RecoveryCandidateId,
        input_node: u64,
        origins: &[u64],
        rule: &FramingKind,
        basis: FramingSelectionBasis,
    ) -> Result<(), RecoveryExecutionError> {
        // Each rule gets its own terminal receipt. Coverage counts the excluded
        // source once even when several widths each fail the same mapping check
        let limitation = RecoveryOmission::FramingMappingRejected { input_node };
        if !self.omissions.contains(&limitation) {
            self.omissions.push(limitation);
        }
        self.finish_json_receipt(
            candidate_id,
            origins,
            super::runner::JsonReceiptSpec {
                stage: RecoveryStage::MaterializeFraming,
                node_kind: "framing_mapping_rejected",
                details: serde_json::json!({
                    "input_node": input_node, "framing_rule": rule,
                    "selection_basis": basis, "reason": "invalid_source_mapping",
                }),
                relation: "framing_rejected",
                status: EvidenceStatus::ConstraintFailed,
                reason: "Source observations did not establish a valid gap-free byte mapping for this framing input",
            },
            |node_id| RecoveryResult::Rejected { node_id },
        )
    }

    fn prepare_framing(
        &mut self,
        candidate_id: RecoveryCandidateId,
        input_node: u64,
        origins: &[u64],
        rule: &FramingKind,
        basis: FramingSelectionBasis,
    ) -> Result<Option<PreparedFraming>, RecoveryExecutionError> {
        let prepared = match framing_materialize::prepare_cached(
            self.case,
            input_node,
            rule,
            basis,
            (self.plan.recipes.is_empty() && self.plan.record_schemas.is_empty())
                .then_some(self.policy.temporary_parent.as_path()),
            &mut self.frame_queue.selection,
        ) {
            Ok(prepared) => prepared,
            // This sample lacks a complete source witness. The rule says
            // nothing about other runs, and no frame has been committed yet
            Err(error)
                if matches!(error.downcast_ref::<DiscoveryError>(),
                Some(DiscoveryError::InvalidMapping { sample_id }) if *sample_id == input_node) =>
            {
                self.reject_framing_mapping(candidate_id, input_node, origins, rule, basis)?;
                return Ok(None);
            }
            // Reading a packed discovery report can hit the same live
            // admission limit as committing its materialized frame nodes
            Err(source) => return Err(framing_materialization_error(source)),
        };
        let task = RecoveryTask::MaterializeFraming(rule.clone());
        if !self.check_output(candidate_id, &task, origins, prepared.output_bytes())? {
            return Ok(None);
        }
        let materialization_work = self.node_bytes(input_node)?.len();
        if !self.charge_work(candidate_id, &task, origins, materialization_work)? {
            return Ok(None);
        }
        // A failed transaction would discard the whole partition. Reject impossible
        // batches before allocating thousands of transient nodes and report the real demand
        let used = self.case.nodes().len();
        if prepared.required_nodes > self.case.node_limit().saturating_sub(used) {
            self.finish_resource_exhausted(
                candidate_id,
                task,
                origins,
                RecoveryResource::EvidenceNodes,
                (self.case.node_limit(), used, prepared.required_nodes),
            )?;
            return Ok(None);
        }
        Ok(Some(prepared))
    }

    fn commit_framing(
        &mut self,
        candidate_id: RecoveryCandidateId,
        origins: &[u64],
        prepared: PreparedFraming,
    ) -> Result<(Vec<u64>, Option<u64>, u64), RecoveryExecutionError> {
        self.case_transaction_and_finish(candidate_id, |case| {
            let outcome = framing_materialize::commit_recovery(case, prepared)
                .map_err(framing_materialization_error)?;
            add_transaction_links(
                case,
                outcome.receipt_node,
                origins,
                "framing_execution",
                EvidenceStatus::Observed,
                "The receipt records the exact selected framing rule and its byte ranges",
            )?;
            for frame_node in outcome.frame_nodes.iter().copied().chain(outcome.tail_node) {
                add_transaction_edge(
                    case,
                    l2_workbench::evidence::Edge {
                        from: frame_node,
                        to: outcome.receipt_node,
                        relation: "derived_from".to_owned(),
                        status: EvidenceStatus::Observed,
                        reason: DERIVED_REASON.to_owned(),
                    },
                )?;
            }
            let receipt_node = outcome.receipt_node;
            Ok((
                (outcome.frame_nodes, outcome.tail_node, receipt_node),
                RecoveryResult::Derived {
                    evidence_node_id: receipt_node,
                },
            ))
        })
    }
}

pub(super) fn framing_materialization_error(source: Box<dyn Error>) -> RecoveryExecutionError {
    match source.downcast::<EvidenceError>() {
        Ok(source) => RecoveryExecutionError::Evidence(*source),
        Err(source) => RecoveryExecutionError::Operational {
            stage: RecoveryStage::MaterializeFraming,
            source,
        },
    }
}
