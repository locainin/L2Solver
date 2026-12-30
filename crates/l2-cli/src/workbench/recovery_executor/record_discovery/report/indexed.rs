//! Apply a frozen record hypothesis to the complement of the materialized
//! occurrences, using the original TCP run or the verified decoder output

mod retain;

use super::types::{RecordAnalysis, RecordDiscoveryContext, STATUS_NO_CANDIDATES, operational};
use crate::workbench::{
    framing_materialize::PAGE_BYTES,
    records::service::RecordRun,
    recovery_executor::{
        Executor, RecoveryExecutionError,
        case_input::json_usize,
        record_discovery::input::{RecordCohortOrigin, RecordFrameInput},
    },
};
use l2_workbench::{evidence::Case, recovery::RecoveryError};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;

#[derive(Default, Serialize)]
pub(super) struct IndexedApplication {
    pub(super) runs: Vec<IndexedRun>,
    pub(super) selected: usize,
    pub(super) additional_sessions: usize,
    pub(super) incomplete: bool,
    pub(super) individual: bool,
}

#[derive(Serialize)]
pub(super) struct IndexedRun {
    pub(super) input_node: u64,
    pub(super) receipt_node: u64,
    pub(super) first_frame: usize,
    pub(super) end_frame: usize,
    pub(super) promoted: usize,
    frame_width: usize,
    selected: usize,
    unknown: usize,
    #[serde(skip)]
    template: RecordFrameInput,
    #[serde(skip)]
    ordinals: Vec<usize>,
}

// The uniform report and every family must agree on the available slots.
// They share projections by receipt and ordinal, so their combined demand
// is bounded by the original cohort, even for overlapping selectors
struct ProjectionSpace {
    nodes: usize,
    bytes: usize,
}

impl ProjectionSpace {
    fn new(case: &Case, context: &RecordDiscoveryContext) -> Self {
        // Reserve the report and its learning links before the two source
        // links required by every additional projected occurrence
        let free_nodes = case.node_limit().saturating_sub(case.nodes().len() + 1);
        let free_links = case
            .relationship_limit()
            .saturating_sub(case.relationship_usage())
            .saturating_sub(context.inputs.len());
        let nodes = RecordRun::INLINE_FRAMES
            .saturating_sub(context.application_inputs.len())
            .min(free_nodes)
            .min(free_links / 2);
        Self {
            nodes,
            bytes: PAGE_BYTES,
        }
    }

    const fn reserve(self, count: usize, bytes: usize) -> Option<Self> {
        if count > self.nodes || bytes > self.bytes {
            return None;
        }
        Some(Self {
            nodes: self.nodes - count,
            bytes: self.bytes - bytes,
        })
    }
}

impl IndexedRun {
    pub(super) const fn indexed_count(&self) -> usize {
        self.end_frame - self.first_frame - self.promoted
    }

    fn inspect(
        &mut self,
        executor: &Executor<'_>,
        members: &[RecordFrameInput],
        selector: Option<&super::family::FamilySelection>,
        track_ordinals: bool,
    ) -> Result<(), RecoveryExecutionError> {
        let width = self.frame_width;
        let source = executor
            .case
            .node(self.input_node)
            .and_then(|node| node.blob.as_deref())
            .and_then(|blob| executor.case.blob(blob))
            .ok_or(RecoveryError::InvariantFailure)?;
        let bytes = source
            .bytes
            .get(self.first_frame * width..self.end_frame * width)
            .ok_or(RecoveryError::InvariantFailure)?;
        // A selector-free run accepts the whole complement by definition. Its bounds,
        // prefix and promoted ordinals were checked before this point. Assembly still
        // visits every selected frame, and the same work remains charged to this pass
        if selector.is_none() && !track_ordinals {
            executor.check_cancelled()?;
            self.selected = self.indexed_count();
            return Ok(());
        }
        let mut promoted = members.iter().skip(self.first_frame).peekable();
        let mut ordinal = self.first_frame;
        for page in bytes.chunks(PAGE_BYTES / width * width) {
            executor.check_cancelled()?;
            for frame in page.chunks_exact(width) {
                let current = ordinal;
                ordinal += 1;
                if promoted
                    .next_if(|item| item.frame_index == current)
                    .is_some()
                {
                    continue;
                }
                if let Some(selection) = selector {
                    let (selected, known) = selection.classify(frame);
                    if !selected {
                        self.unknown += usize::from(!known);
                        continue;
                    }
                }
                self.selected += 1;
                if track_ordinals {
                    self.ordinals
                        .try_reserve(1)
                        .map_err(|source| operational("record index allocation failed", source))?;
                    self.ordinals.push(current);
                }
            }
        }
        if ordinal != self.end_frame || promoted.next().is_some() {
            return Err(RecoveryError::InvariantFailure.into());
        }
        Ok(())
    }

    // Validate the actual ordering, not only the count. A promoted occurrence
    // must be skipped exactly once and a missing prefix is never evidence
    pub(super) fn from_members(
        details: &Value,
        members: &[RecordFrameInput],
        transformed: bool,
    ) -> Option<Self> {
        let first = members.first()?;
        let width = json_usize(details, "frame_width")?;
        let prefix = json_usize(details, "individually_materialized")?;
        let end = json_usize(details, "frame_count")?;
        if !(2..=PAGE_BYTES).contains(&width)
            || prefix > members.len()
            || members.len() > end
            || !RecordRun::matches_layout(details, width, end, json_usize(details, "input_length")?)
        {
            return None;
        }
        let mut previous = None;
        for (index, frame) in members.iter().enumerate() {
            // A decoded child starts at its local byte offset. TCP children
            // share the stream origin of the contiguous transport run
            let expected_offset = if transformed {
                frame.stream_range.start
            } else {
                first.stream_offset
            };
            if frame.frame_index >= end
                || previous.is_some_and(|ordinal| ordinal >= frame.frame_index)
                || (index < prefix && frame.frame_index != index)
                || frame.session_node_id != first.session_node_id
                || frame.stream_offset != expected_offset
                || frame.byte_length != width
                || frame.stream_range.start != frame.frame_index * width
                || frame.stream_range.end != frame.stream_range.start + width
            {
                return None;
            }
            previous = Some(frame.frame_index);
        }
        Some(Self {
            input_node: details.get("input_node")?.as_u64()?,
            receipt_node: first.receipt_node_id,
            frame_width: width,
            first_frame: prefix,
            end_frame: end,
            promoted: members.len() - prefix,
            template: first.clone(),
            selected: 0,
            unknown: 0,
            ordinals: Vec::new(),
        })
    }
}

impl Executor<'_> {
    // A family may have no matching prefix in a session. Always enumerate the
    // original cohort, never just the members selected during bounded learning
    pub(super) fn inspect_indexed_inputs(
        &mut self,
        cohort: &RecordDiscoveryContext,
        application: &RecordDiscoveryContext,
        analysis: &mut RecordAnalysis,
    ) -> Result<(), RecoveryExecutionError> {
        let mut indexed = IndexedApplication::default();
        let mut sessions = HashSet::new();
        let mut unknown = 0_usize;
        let mut excluded = 0_usize;
        // Retain individual ordinals only while the indexed cohort fits in
        // one page and its mappings fit in the remaining graph
        // Decoded offsets have no direct packet mapping. Always retain their
        // decoder and framing receipt together in a compact run
        let transformed = matches!(cohort.key.origin, RecordCohortOrigin::Transformed { .. });
        let mut remaining = (!transformed && analysis.result != STATUS_NO_CANDIDATES)
            .then(|| ProjectionSpace::new(self.case, cohort));
        for members in cohort
            .application_inputs
            .chunk_by(|a, b| a.receipt_node_id == b.receipt_node_id)
        {
            let first = members.first().ok_or(RecoveryError::InvariantFailure)?;
            let details = &self
                .case
                .node(first.receipt_node_id)
                .ok_or(RecoveryError::InvariantFailure)?
                .details;
            if details.get("individually_materialized").is_none() {
                continue;
            }
            let Some(mut run) = IndexedRun::from_members(details, members, transformed) else {
                indexed.incomplete = true;
                continue;
            };
            if transformed && !RecordRun::matches_decoded_source(self.case, run.input_node, details)
            {
                indexed.incomplete = true;
                continue;
            }
            if run.indexed_count() == 0 {
                continue;
            }
            let bytes = run.indexed_count() * run.frame_width;
            if !self.charge_record_case_work(bytes)? {
                indexed.incomplete = true;
                break;
            }
            remaining = remaining.and_then(|space| space.reserve(run.indexed_count(), bytes));
            run.inspect(
                self,
                members,
                analysis.family_selection.as_ref(),
                remaining.is_some(),
            )?;
            unknown += run.unknown;
            excluded += run.indexed_count() - run.selected;
            if run.selected > 0 {
                sessions.insert(first.session_node_id);
            }
            indexed.selected = indexed
                .selected
                .checked_add(run.selected)
                .ok_or(RecoveryError::InvariantFailure)?;
            indexed
                .runs
                .try_reserve(1)
                .map_err(|source| operational("record run allocation failed", source))?;
            indexed.runs.push(run);
        }
        if let Some(selection) = &mut analysis.family_selection {
            selection.include_indexed(indexed.selected, excluded, unknown, !indexed.incomplete);
        }
        for input in application.application_inputs.iter() {
            sessions.remove(&input.session_node_id);
        }
        indexed.additional_sessions = sessions.len();
        indexed.individual = remaining.is_some() && !indexed.incomplete && indexed.selected > 0;
        analysis.search_exhaustive_within_plan &=
            !indexed.incomplete && indexed.selected == analysis.partition.borrowed_count();
        analysis.indexed = indexed;
        Ok(())
    }
}

impl Executor<'_> {
    // Reclassify only after the reports and application inputs were committed
    // and assembly was offered the complete frozen selection. An incomplete
    // selector or failed boundary proof still leaves the records outstanding
    pub(super) fn reconcile_indexed_inputs(
        &mut self,
        reports: &[super::RecordReportOutput],
    ) -> Result<(), RecoveryExecutionError> {
        use crate::workbench::recovery_executor::frame_queue::RecordInterval;

        for report in reports {
            let analysis = &report.analysis;
            if analysis.family_selection.is_some() || analysis.indexed.runs.is_empty() {
                continue;
            }
            let covered = !reports.iter().any(|candidate| {
                candidate.context.key == report.context.key && candidate.analysis.indexed.incomplete
            });
            for run in &analysis.indexed.runs {
                // Record selection reads the immutable source past any blocked
                // file scan. The latter keeps its own cursor and omission
                let covered = covered && run.selected == run.indexed_count();
                let mut interval = RecordInterval {
                    receipt_node: run.receipt_node,
                    input_node: run.input_node,
                    first_frame: run.first_frame,
                    end_frame: run.end_frame,
                    promoted: run.promoted,
                };
                let pending = interval.omission(self.case, false);
                // A lone seed borrowed its immediate successor for learning.
                // This changes only the learning suffix, never the run applied
                if covered && analysis.partition.paged_training.is_some() {
                    interval.first_frame += 1;
                }
                let sampling = interval.omission(self.case, true);
                // The receipt index narrows the search. Keep the exact source,
                // boundaries and promotion count comparison before replacing
                let slot = self
                    .derived_discovery
                    .record_slot(&self.omissions, run.receipt_node)?;
                if let Some(existing) = slot
                    .and_then(|slot| self.omissions.get_mut(slot))
                    .filter(|item| **item == pending || **item == sampling)
                {
                    // Later training may discover a different schema. It cannot
                    // complete a dependency left blocked by an earlier report
                    if !covered || report.context.sampling == super::LearningSample::SessionPrefix {
                        *existing = if covered { sampling } else { pending };
                    }
                } else {
                    // A pre-existing Case may have been framed in a prior command
                    self.omissions.try_reserve(1).map_err(|source| {
                        operational("record coverage allocation failed", source)
                    })?;
                    self.omissions
                        .push(if covered { sampling } else { pending });
                }
            }
        }
        Ok(())
    }
}
