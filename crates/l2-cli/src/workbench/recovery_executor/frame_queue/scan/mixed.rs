//! A promoted frame may have both terminal and still-viable transform proposals

use super::{
    BudgetCheck, Executor, FrameTrace, PAGE_BYTES, Probe, RecoveryCandidateId, RecoveryError,
    RecoveryExecutionError, geometry,
};
use crate::workbench::{
    framing_materialize::FramingSelectionBasis, recovery_executor::RecoveryTask,
};
use l2_workbench::{derivation::Recipe, protocol::FramingKind};
use serde::Serialize;

#[derive(Serialize)]
struct TerminalOutput {
    // Whole-input proposals precede regional proposals, in retained report order
    proposal_index: usize,
    output_hex: String,
    work_bytes: usize,
}

#[derive(Default, Serialize)]
pub(in crate::workbench::recovery_executor) struct TerminalChecks {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    terminal_outputs: Vec<TerminalOutput>,
    #[serde(skip_serializing_if = "Option::is_none")]
    terminal_probe_work_bytes: Option<usize>,
}

impl TerminalChecks {
    pub(in crate::workbench::recovery_executor) const fn has_outputs(&self) -> bool {
        !self.terminal_outputs.is_empty()
    }

    pub(in crate::workbench::recovery_executor) fn pending(
        &self,
        mut recipes: Vec<Recipe>,
    ) -> Vec<Recipe> {
        let mut done = self.terminal_outputs.iter().peekable();
        let mut position = 0;
        recipes.retain(|_| {
            let finished = done.next_if(|row| row.proposal_index == position).is_some();
            position += 1;
            !finished
        });
        recipes
    }
}

impl Executor<'_> {
    pub(in crate::workbench::recovery_executor) fn screen_mixed_recipes<'a>(
        &mut self,
        candidate: RecoveryCandidateId,
        input: u64,
        parent: RecoveryCandidateId,
        recipes: impl Iterator<Item = &'a Recipe>,
    ) -> Result<TerminalChecks, RecoveryExecutionError> {
        let mut checks = TerminalChecks::default();
        if !self.plan.discover_transforms
            || !self.plan.recipes.is_empty()
            || !self.plan.record_schemas.is_empty()
            || !matches!(
                self.framing_selection_bases.get(&parent),
                Some(FramingSelectionBasis::Discovered { .. })
            )
            || !self.derived_discovery.has_context(input)
            || self.coordinator.remaining_transform_proposal_associations() == 0
            || self.coordinator.candidate_count() >= self.coordinator.resources().max_candidates
        {
            return Ok(checks);
        }
        let parent = self
            .coordinator
            .candidate(parent)
            .ok_or(RecoveryError::InvariantFailure)?;
        let RecoveryTask::MaterializeFraming(rule) = parent.task() else {
            return Ok(checks);
        };
        let frame = self
            .case
            .node(input)
            .ok_or(RecoveryError::InvariantFailure)?;
        if frame.kind != "custom_protocol_frame"
            || !frame.ranges.is_empty()
            || !frame
                .details
                .get("input_node")
                .and_then(serde_json::Value::as_u64)
                .and_then(|id| self.case.node(id))
                .is_some_and(|node| {
                    node.kind == "decoding_output" && self.derived_discovery.has_context(node.id)
                })
        {
            return Ok(checks);
        }
        let depth = self
            .policy
            .resources
            .max_depth
            .saturating_sub(parent.depth());
        let bytes = &self.coordinator.input_blob(self.case, candidate)?.bytes;
        if depth <= 1 || bytes.len() > PAGE_BYTES {
            return Ok(checks);
        }
        let available = self.coordinator.remaining_work_bytes();
        let mut probe = Probe::new(&self.policy, true, available)?;
        probe.contextual = true;
        if let FramingKind::FixedSize { bytes } = rule {
            probe.fixed_width = Some(*bytes);
        }
        // No shared witness across independent tasks. Only a recipe whose
        // entire cohort is too short for an automatic record may stop here
        for (proposal_index, recipe) in recipes.take(32).enumerate() {
            if geometry::maximum_output(recipe, probe.fixed_width).is_none_or(|n| n > 2) {
                continue;
            }
            probe.attempts = 1;
            probe.limited = false;
            probe.trace = Some(FrameTrace::default());
            if !probe.check_recipes(bytes, depth, vec![recipe.clone()])?
                && !probe.limited
                && let Some((output_hex, work_bytes)) =
                    probe.trace.take().and_then(FrameTrace::single_output)
            {
                checks.terminal_outputs.push(TerminalOutput {
                    proposal_index,
                    output_hex,
                    work_bytes,
                });
            }
        }
        let charged = available - probe.remaining;
        if charged != 0 {
            if self.coordinator.charge_case_work(charged) != BudgetCheck::WithinBudget {
                return Err(RecoveryError::InvariantFailure.into());
            }
            checks.terminal_probe_work_bytes = Some(charged);
        }
        Ok(checks)
    }
}
