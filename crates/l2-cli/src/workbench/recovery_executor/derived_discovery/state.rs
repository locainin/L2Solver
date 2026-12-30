use super::drain::{
    ancestry_label, contextual_transform_output, generation_id, invalid_work, operational,
};
use crate::workbench::recovery_executor::{
    RecoveryCandidateId, RecoveryExecutionError,
    framing::skip_screened_frame,
    framing_discovery::{
        FramingCohortKey, FramingDiscoveryPlan, FramingInput, range_covered_by_native_messages,
    },
    record_discovery::{RecordCohortKey, RecordCohortOrigin},
};
use l2_workbench::{
    derivation::Recipe,
    evidence::{Case, Node},
    protocol::{ByteRange as StreamRange, Direction, FramingKind, ProtocolLimits},
    recovery::{RecoveryCoordinator, RecoveryError},
};
use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::{
    slots::OmissionSlots,
    spans::{RecordSpan, RecordSpans},
};
use std::sync::Arc;

const ROOT_ANCESTRY: u64 = 0;

#[derive(Clone, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub(super) enum AncestryStep {
    Transform(Recipe),
    Framing(FramingKind),
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct AncestryPath {
    pub(super) id: u64,
    pub(super) parent: u64,
    pub(super) step: AncestryStep,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize)]
pub(super) struct DerivedFramingCohortKey {
    pub(super) tcp: FramingCohortKey,
    pub(super) ancestry_id: u64,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct DerivedByteContext {
    pub(super) cohort: Arc<FramingCohortKey>,
    pub(super) input: FramingInput,
    pub(super) ancestry_id: u64,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct PendingFramingInput {
    pub(super) context: Arc<DerivedByteContext>,
    pub(super) parent: RecoveryCandidateId,
}

#[derive(Clone, Copy)]
pub(in crate::workbench::recovery_executor) struct TransformOutputRegistration<'a> {
    pub(super) input_node: u64,
    pub(super) output_node: u64,
    pub(super) receipt_node: u64,
    pub(super) parent: RecoveryCandidateId,
    pub(super) recipe: &'a Recipe,
    pub(super) maximum_contexts: usize,
    pub(super) limits: ProtocolLimits,
}

#[derive(Clone, Copy)]
pub(in crate::workbench::recovery_executor) struct MaterializedFrameRegistration<'a> {
    pub(in crate::workbench::recovery_executor) input_node: u64,
    pub(in crate::workbench::recovery_executor) receipt_node: u64,
    pub(in crate::workbench::recovery_executor) frame_node_ids: &'a [u64],
    pub(in crate::workbench::recovery_executor) rule: &'a FramingKind,
    pub(in crate::workbench::recovery_executor) parent: RecoveryCandidateId,
    pub(in crate::workbench::recovery_executor) discover_records: bool,
    pub(in crate::workbench::recovery_executor) maximum_contexts: usize,
}

pub(in crate::workbench::recovery_executor) struct DerivedFramingCohort {
    pub(in crate::workbench::recovery_executor) key: FramingCohortKey,
    pub(in crate::workbench::recovery_executor) ancestry_id: String,
    pub(in crate::workbench::recovery_executor) inputs: Vec<FramingInput>,
    pub(in crate::workbench::recovery_executor) parents: Vec<RecoveryCandidateId>,
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize)]
pub(super) struct DerivedGenerationId {
    pub(super) node_id: u64,
    pub(super) source_id: String,
    pub(super) scope: String,
    pub(super) session: u64,
    pub(super) direction: Direction,
    pub(super) ancestry_id: u64,
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor) struct DerivedDiscovery {
    #[serde(with = "crate::workbench::recovery_executor::checkpoint::collections::hash_map")]
    pub(super) contexts_by_node: HashMap<u64, Arc<DerivedByteContext>>,
    #[serde(skip)]
    pub(super) slots: OmissionSlots,
    generations: BTreeSet<DerivedGenerationId>,
    ancestry_paths: Vec<AncestryPath>,
    #[serde(with = "crate::workbench::recovery_executor::checkpoint::collections::btree_map")]
    pub(super) pending_framing: BTreeMap<DerivedFramingCohortKey, Vec<PendingFramingInput>>,
    #[serde(with = "crate::workbench::recovery_executor::checkpoint::collections::btree_map")]
    pub(super) pending_records: BTreeMap<RecordCohortKey, RecordSpans>,
    pub(super) omission_counts: BTreeMap<String, BTreeMap<std::borrow::Cow<'static, str>, usize>>,
}

impl DerivedDiscovery {
    pub(in crate::workbench::recovery_executor) fn validate_checkpoint_recipes(
        &self,
    ) -> Result<(), RecoveryError> {
        for path in &self.ancestry_paths {
            if let AncestryStep::Transform(recipe) = &path.step {
                RecoveryCoordinator::validate_checkpoint_recipe(recipe)?;
            }
        }
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn seed_tcp_contexts(
        &mut self,
        plan: &FramingDiscoveryPlan,
        maximum_contexts: usize,
    ) -> Result<(), RecoveryExecutionError> {
        for (cohort, input) in plan.cohort_inputs() {
            if self.contexts_by_node.contains_key(&input.node_id) {
                continue;
            }
            // A complete native message already accounts for every observed byte in this run
            let fully_covered =
                plan.native_http_message_ranges(input.node_id)
                    .is_some_and(|message_ranges| {
                        range_covered_by_native_messages(
                            StreamRange {
                                start: 0,
                                end: input.byte_length,
                            },
                            message_ranges,
                        )
                    });
            if fully_covered {
                continue;
            }
            if self.contexts_by_node.len() >= maximum_contexts {
                self.record_omission(&input.source_id, "derived_context_limit")?;
                continue;
            }
            let context = DerivedByteContext {
                cohort: Arc::new(cohort.clone()),
                input: input.clone(),
                ancestry_id: ROOT_ANCESTRY,
            };
            self.contexts_by_node
                .insert(input.node_id, Arc::new(context));
        }
        Ok(())
    }

    pub(in crate::workbench::recovery_executor) fn has_context(&self, node_id: u64) -> bool {
        self.contexts_by_node.contains_key(&node_id)
    }

    pub(in crate::workbench::recovery_executor) fn registered_frame(
        &self,
        case: &Case,
        node_id: u64,
    ) -> bool {
        if self.has_context(node_id) {
            return true;
        }
        // A terminal frame still belongs to the derived record cohort. Only
        // accept a decoded parent registered by this execution, created before
        // its child. An imported disposition alone cannot suppress a TCP scan
        case.node(node_id)
            .filter(|node| skip_screened_frame(node))
            .and_then(|frame| frame.details.get("input_node")?.as_u64())
            .filter(|input| *input < node_id && self.has_context(*input))
            .and_then(|input| case.node(input))
            .is_some_and(|node| node.kind == "decoding_output")
    }

    pub(in crate::workbench::recovery_executor) fn discard_pending_framing(&mut self) {
        self.pending_framing.clear();
    }

    pub(in crate::workbench::recovery_executor) fn register_transform_output(
        &mut self,
        case: &Case,
        registration: TransformOutputRegistration<'_>,
    ) -> Result<bool, RecoveryExecutionError> {
        let TransformOutputRegistration {
            input_node,
            output_node,
            receipt_node,
            parent,
            recipe,
            maximum_contexts,
            limits,
        } = registration;
        let Some(parent_context) = self.contexts_by_node.get(&input_node).cloned() else {
            return Ok(false);
        };
        let (blob_id, byte_length) =
            contextual_transform_output(case, input_node, output_node, receipt_node)?;
        if byte_length == 0 {
            return Ok(false);
        }
        if byte_length > limits.max_run_bytes {
            self.record_omission(&parent_context.input.source_id, "run_too_large")?;
            return Ok(false);
        }
        let Some(ancestry_id) = self.extend_ancestry(
            parent_context.ancestry_id,
            AncestryStep::Transform(recipe.clone()),
            maximum_contexts,
        )?
        else {
            self.record_omission(&parent_context.input.source_id, "ancestry_limit")?;
            return Ok(false);
        };
        let mut input = parent_context.input.clone();
        input.node_id = output_node;
        input.blob_id = blob_id;
        input.byte_length = byte_length;
        // Decoded output has its own exact byte origin and begins at offset zero
        input.stream_offset = 0;
        let generation = generation_id(&input, ancestry_id);
        if self.generations.contains(&generation) {
            return Ok(false);
        }
        if self.contexts_by_node.len() >= maximum_contexts {
            self.record_omission(&parent_context.input.source_id, "derived_context_limit")?;
            return Ok(false);
        }
        self.contexts_by_node
            .try_reserve(1)
            .map_err(|source| operational("derived context allocation failed", source))?;
        self.generations.insert(generation);
        let context = DerivedByteContext {
            cohort: parent_context.cohort.clone(),
            input,
            ancestry_id,
        };
        let context = Arc::new(context);
        self.contexts_by_node
            .insert(output_node, Arc::clone(&context));
        self.pending_framing
            .entry(DerivedFramingCohortKey {
                tcp: (*context.cohort).clone(),
                ancestry_id,
            })
            .or_default()
            .push(PendingFramingInput { context, parent });
        Ok(true)
    }

    pub(in crate::workbench::recovery_executor) fn register_materialized_frames(
        &mut self,
        case: &Case,
        registration: MaterializedFrameRegistration<'_>,
    ) -> Result<(), RecoveryExecutionError> {
        let MaterializedFrameRegistration {
            input_node,
            receipt_node,
            frame_node_ids,
            rule,
            parent,
            discover_records,
            maximum_contexts,
        } = registration;
        let Some(parent_context) = self.contexts_by_node.get(&input_node).cloned() else {
            return Ok(());
        };
        let Some(ancestry_id) = self.extend_ancestry(
            parent_context.ancestry_id,
            AncestryStep::Framing(rule.clone()),
            maximum_contexts,
        )?
        else {
            for _ in frame_node_ids {
                self.record_omission(&parent_context.input.source_id, "ancestry_limit")?;
            }
            return Ok(());
        };
        let mut records = Vec::new();
        for frame_node_id in frame_node_ids {
            let frame = case
                .node(*frame_node_id)
                .ok_or(RecoveryError::UnknownEvidenceNode {
                    node_id: *frame_node_id,
                })?;
            let Some((blob_id, byte_length)) = Self::frame_blob(case, frame)? else {
                self.record_omission(&parent_context.input.source_id, "invalid_derived_frame")?;
                continue;
            };
            // Only transformable children require a separate ancestry alias
            if !skip_screened_frame(frame) {
                let mut input = parent_context.input.clone();
                input.node_id = frame.id;
                blob_id.clone_into(&mut input.blob_id);
                input.byte_length = byte_length;
                input.stream_offset = 0;
                let context = DerivedByteContext {
                    cohort: Arc::clone(&parent_context.cohort),
                    input,
                    ancestry_id,
                };
                if !self.retain_frame_context(context, maximum_contexts)? {
                    continue;
                }
            }
            if discover_records {
                RecordSpan::register(&mut records, parent, receipt_node, frame.id)?;
            }
        }
        if !records.is_empty() {
            let key = parent_context.record_key(rule, ancestry_id)?;
            if let Some(pending) = self.pending_records.get_mut(&key) {
                for (owner, span) in records {
                    span.append(pending, owner)?;
                }
            } else {
                self.pending_records.insert(key, records);
            }
        }
        Ok(())
    }

    fn retain_frame_context(
        &mut self,
        context: DerivedByteContext,
        maximum_contexts: usize,
    ) -> Result<bool, RecoveryExecutionError> {
        let generation = generation_id(&context.input, context.ancestry_id);
        if self.generations.contains(&generation) {
            return Ok(false);
        }
        if self.contexts_by_node.len() >= maximum_contexts {
            self.record_omission(&context.input.source_id, "derived_context_limit")?;
            return Ok(false);
        }
        self.contexts_by_node
            .try_reserve(1)
            .map_err(|source| operational("derived context allocation failed", source))?;
        self.generations.insert(generation);
        self.contexts_by_node
            .insert(context.input.node_id, Arc::new(context));
        Ok(true)
    }

    fn frame_blob<'a>(
        case: &Case,
        frame: &'a Node,
    ) -> Result<Option<(&'a str, usize)>, RecoveryExecutionError> {
        if frame.kind != "custom_protocol_frame" {
            return Ok(None);
        }
        let Some(blob_id) = frame.blob.as_deref() else {
            return Ok(None);
        };
        let byte_length = crate::workbench::framing_materialize::frame_stream_range(&frame.details)
            .and_then(|range| range.end.checked_sub(range.start))
            .ok_or(RecoveryError::InvariantFailure)?;
        if case
            .blob(blob_id)
            .is_none_or(|blob| blob.bytes.len() != byte_length)
        {
            return Err(RecoveryError::InvariantFailure.into());
        }
        Ok(Some((blob_id, byte_length)))
    }

    fn extend_ancestry(
        &mut self,
        parent: u64,
        step: AncestryStep,
        maximum_paths: usize,
    ) -> Result<Option<u64>, RecoveryExecutionError> {
        if let Some(path) = self
            .ancestry_paths
            .iter()
            .find(|path| path.parent == parent && path.step == step)
        {
            return Ok(Some(path.id));
        }
        if self.ancestry_paths.len() >= maximum_paths {
            return Ok(None);
        }
        self.ancestry_paths
            .try_reserve(1)
            .map_err(|source| operational("derived ancestry allocation failed", source))?;
        let id = u64::try_from(self.ancestry_paths.len())
            .ok()
            .and_then(|length| length.checked_add(1))
            .ok_or_else(|| invalid_work("derived ancestry identifier overflowed"))?;
        self.ancestry_paths.push(AncestryPath { id, parent, step });
        Ok(Some(id))
    }

    pub(super) fn record_omission(
        &mut self,
        source_id: &str,
        reason: &'static str,
    ) -> Result<(), RecoveryExecutionError> {
        let count = self
            .omission_counts
            .entry(source_id.to_owned())
            .or_default()
            .entry(reason.into())
            .or_default();
        *count = count
            .checked_add(1)
            .ok_or_else(|| invalid_work("derived omission reason count overflowed"))?;
        Ok(())
    }
}

impl DerivedByteContext {
    fn record_key(
        &self,
        rule: &FramingKind,
        ancestry_id: u64,
    ) -> Result<RecordCohortKey, RecoveryExecutionError> {
        let framing_rule_json = serde_json::to_string(rule).map_err(|source| {
            operational("derived framing ancestry serialization failed", source)
        })?;
        Ok(RecordCohortKey {
            source_id: self.cohort.source_id.clone(),
            scope_json: self.cohort.scope.clone(),
            endpoints_json: self.cohort.endpoint_pair.clone(),
            direction: self.cohort.direction,
            origin: RecordCohortOrigin::Transformed {
                ancestry_id: ancestry_label(ancestry_id),
            },
            framing_rule_json,
        })
    }
}
