//! File screening over indexed and materialized frames. Only the evidence path can confirm a finding

mod bytes;
mod geometry;
mod mixed;
pub(in crate::workbench::recovery_executor) use mixed::TerminalChecks;
mod terminal;

use super::{
    BudgetCheck, Executor, PAGE_BYTES, Partition, RecoveryError, RecoveryExecutionError,
    RecoveryOmission,
};
use crate::workbench::{
    framing_materialize::{CheckedRows, ContentScreen, FrameTrace, PreparedFraming},
    recovery_executor::{RecoveryCandidateId, RecoveryExecutionPolicy, RecoveryStage},
};
use l2_workbench::{
    artifact::{
        ArtifactValidationOutcome, ArtifactValidator, EmbeddedDiscoveryOmissions,
        discover_embedded_objects_with_work,
    },
    derivation::{DerivationStatus, StepFailure, StepStatus, run_with_limits},
    protocol::{FrameBoundary, FramingKind, frame_boundaries},
    recovery::regions::{
        TransformRegionOmissions, screen_transform_recipes, transform_discovery_scan_work_bound,
    },
};

#[derive(Default)]
pub(super) struct Page {
    pub(super) selected: Vec<usize>,
    pub(super) inconclusive: usize,
    pub(super) gaps: Vec<u8>,
    pub(super) blocked: Vec<u8>,
    pub(super) reason: Option<&'static str>,
    pub(super) checked: CheckedRows,
    pub(super) checked_frames: usize,
    pub(super) checked_bitmap: Vec<u8>,
}

// Promote hits with their original ordinal. Mapped rows can also retain a
// trace of direct terminal transforms that did not produce a recognized file
struct Probe<'a> {
    policy: &'a RecoveryExecutionPolicy,
    validator: ArtifactValidator,
    transforms: bool,
    contextual: bool,
    witnesses: terminal::Witnesses,
    fixed_width: Option<usize>,
    block: Option<&'static str>,
    blocked: Option<&'static str>,
    remaining: usize,
    attempts: usize,
    limited: bool,
    trace: Option<FrameTrace>,
}

impl Executor<'_> {
    // Keep every irregular frame for record analysis. A complete negative or
    // a precise region count or byte omission can be recorded on the original node
    // All other limitations, hits and nested decodes take the ordinary path
    pub(in crate::workbench::recovery_executor) fn screen_materialized(
        &mut self,
        parent: RecoveryCandidateId,
        prepared: &mut PreparedFraming,
        rule: &FramingKind,
        contextual: bool,
    ) -> Result<bool, RecoveryExecutionError> {
        let Some(run) = prepared
            .individual_bytes()
            .filter(|data| data.len() > PAGE_BYTES)
        else {
            return Ok(false);
        };
        let available = self.coordinator.remaining_work_bytes();
        // Charge the additional boundary pass, including any unexamined tail
        let Some(remaining) = available.checked_sub(run.len()) else {
            return Ok(false);
        };
        let parent_depth = self
            .coordinator
            .candidate(parent)
            .ok_or(RecoveryError::InvariantFailure)?
            .depth();
        let depth = self.policy.resources.max_depth.saturating_sub(parent_depth);
        let mut probe = Probe::new(&self.policy, true, remaining)?;
        probe.contextual = contextual;
        // Retain one disposition per mapped frame and a bounded output witness
        let mut screen = ContentScreen::new(prepared.required_nodes).map_err(|source| {
            RecoveryExecutionError::Operational {
                stage: RecoveryStage::MaterializeFraming,
                source: Box::new(source),
            }
        })?;
        for boundary in frame_boundaries(run, rule) {
            let FrameBoundary::Frame(range) = boundary else {
                break;
            };
            let bytes = run
                .get(range.start..range.end)
                .ok_or(RecoveryError::InvariantFailure)?;
            let trace = if bytes.len() <= PAGE_BYTES
                && let Some(left) = probe.remaining.checked_sub(probe.scan_cost(bytes.len())?)
            {
                probe.remaining = left;
                let mut trace = FrameTrace::default();
                trace.compact = contextual;
                probe.trace = Some(trace);
                if probe.check_frame(bytes, depth)? || probe.limited {
                    None
                } else {
                    probe.trace.take()
                }
            } else {
                None
            };
            screen
                .push(trace)
                .map_err(|source| RecoveryExecutionError::Operational {
                    stage: RecoveryStage::MaterializeFraming,
                    source: Box::new(source),
                })?;
        }
        let charged = available - probe.remaining;
        if self.coordinator.charge_case_work(charged) != BudgetCheck::WithinBudget {
            return Err(RecoveryError::InvariantFailure.into());
        }
        prepared.record_content_screen(screen, charged);
        Ok(true)
    }

    pub(super) fn scan_frames(
        &mut self,
        part: &Partition,
        stop: usize,
    ) -> Result<Option<Page>, RecoveryExecutionError> {
        let depth = self
            .coordinator
            .candidate(part.parent)
            .ok_or(RecoveryError::InvariantFailure)?
            .depth();
        let available = self.coordinator.remaining_work_bytes();
        let contextual = self.node_kind(part.input)? == "decoding_output";
        let mut probe = Probe::new(&self.policy, self.plan.discover_transforms, available)?;
        probe.contextual = contextual;
        if contextual {
            if let super::RecoveryTask::MaterializeFraming(FramingKind::FixedSize { bytes }) =
                part.task(self)?
            {
                probe.fixed_width = Some(bytes);
            }
            // Transform discovery keys include the exact origin, so a new
            // indexed frame cannot merge with an earlier proposal receipt
            let limits = self.coordinator.resources();
            probe.block = if depth >= limits.max_depth {
                Some("depth_limit")
            } else if self.coordinator.candidate_count() >= limits.max_candidates {
                Some("candidate_limit")
            } else if self.coordinator.remaining_transform_proposal_associations() == 0 {
                Some("proposal_limit")
            } else {
                None
            };
        }
        let each = probe.scan_cost(part.width)?;
        let requested = each
            .checked_mul(stop - part.next)
            .ok_or(RecoveryError::InvariantFailure)?;
        let Some(extra) = available.checked_sub(requested) else {
            let BudgetCheck::Exhausted {
                resource,
                limit,
                used,
                requested,
            } = self.coordinator.charge_case_work(requested)
            else {
                return Err(RecoveryError::InvariantFailure.into());
            };
            self.omissions.push(RecoveryOmission::ResourceExhausted {
                task: part.task(self)?,
                input_node_ids: vec![part.input],
                resource,
                limit,
                used,
                requested,
            });
            return Ok(None);
        };
        // Reserve the entire raw page before spending any work on previews
        probe.remaining = extra;
        let page = part
            .bytes(self.case)
            .and_then(|bytes| bytes.get(part.next * part.width..stop * part.width))
            .ok_or(RecoveryError::InvariantFailure)?;
        let result = probe.screen(
            page,
            part,
            self.policy.resources.max_depth.saturating_sub(depth),
        )?;
        if self
            .coordinator
            .charge_case_work(available - probe.remaining)
            != BudgetCheck::WithinBudget
        {
            return Err(RecoveryError::InvariantFailure.into());
        }
        Ok(Some(result))
    }
}

impl<'a> Probe<'a> {
    fn new(
        policy: &'a RecoveryExecutionPolicy,
        transforms: bool,
        remaining: usize,
    ) -> Result<Self, RecoveryExecutionError> {
        Ok(Self {
            policy,
            validator: ArtifactValidator::new(policy.artifact_validation_policy)
                .map_err(|error| RecoveryExecutionError::InvalidPolicy(error.to_string()))?,
            transforms,
            contextual: false,
            witnesses: terminal::Witnesses::default(),
            fixed_width: None,
            block: None,
            blocked: None,
            remaining,
            attempts: 0,
            limited: false,
            trace: None,
        })
    }

    fn check_frame(&mut self, bytes: &[u8], depth: usize) -> Result<bool, RecoveryExecutionError> {
        self.attempts = 32;
        self.limited = false;
        self.blocked = None;
        self.inspect(bytes, depth.min(4), true)
    }

    fn scan_cost(&self, len: usize) -> Result<usize, RecoveryError> {
        let transforms = if self.transforms {
            transform_discovery_scan_work_bound(len).ok_or(RecoveryError::InvariantFailure)?
        } else {
            0
        };
        transforms
            .checked_add(3 * len)
            .ok_or(RecoveryError::InvariantFailure)
    }

    fn screen(
        &mut self,
        page: &[u8],
        part: &Partition,
        depth: usize,
    ) -> Result<Page, RecoveryExecutionError> {
        let mut result = Page::default();
        let count = page.len() / part.width;
        let mut last_negative = None;
        let mut negative_bytes = [false; 256];
        for (offset, bytes) in page.chunks_exact(part.width).enumerate() {
            // Only complete byte-only negatives can share an evaluation
            let known_byte = match bytes {
                [value] => negative_bytes.get_mut(usize::from(*value)),
                _ => None,
            };
            if known_byte.as_deref() == Some(&true) || last_negative == Some(bytes) {
                continue;
            }
            let ordinal = part.next + offset;
            if self.contextual {
                self.trace = Some(FrameTrace::default());
            }
            if self.check_frame(bytes, depth)? {
                result.selected.push(ordinal);
            } else if self.limited {
                mark(&mut result.gaps, offset, count)?;
                if let Some(reason) = self.blocked {
                    mark(&mut result.blocked, offset, count)?;
                    result.reason = Some(reason);
                }
                result.inconclusive += 1;
            } else if let Some(mut trace) = self.trace.take() {
                let before = result.checked.len();
                if !result
                    .checked
                    .retain(ordinal, &mut trace)
                    .map_err(terminal::encoding)?
                {
                    result.selected.push(ordinal);
                } else if result.checked.len() != before {
                    mark(&mut result.checked_bitmap, offset, count)?;
                    result.checked_frames += 1;
                } else if let Some(known) = known_byte {
                    *known = true;
                } else {
                    last_negative = Some(bytes);
                }
            } else if let Some(known) = known_byte {
                *known = true;
            } else {
                last_negative = Some(bytes);
            }
        }
        Ok(result)
    }

    fn inspect(
        &mut self,
        bytes: &[u8],
        depth: usize,
        root: bool,
    ) -> Result<bool, RecoveryExecutionError> {
        // A zero expansion budget routes archives to ordinary metered validation
        if !matches!(
            self.validator.validate_with_zip_budget(bytes, &mut 0),
            ArtifactValidationOutcome::Unsupported { .. }
        ) || crate::export::contains_bounded_media(bytes)
        {
            return Ok(true);
        }
        let report = discover_embedded_objects_with_work(bytes, self.policy.embedded_limits, 0)
            .map_err(|source| RecoveryExecutionError::Operational {
                stage: RecoveryStage::EmbeddedDiscovery,
                source: Box::new(source),
            })?;
        if !report.candidates.is_empty()
            || report.omissions != EmbeddedDiscoveryOmissions::default()
        {
            return Ok(true);
        }
        if !self.transforms {
            return Ok(false);
        }
        self.inspect_transforms(bytes, depth, root)
    }

    fn inspect_transforms(
        &mut self,
        bytes: &[u8],
        depth: usize,
        root: bool,
    ) -> Result<bool, RecoveryExecutionError> {
        let limits = self.policy.transform_exploration;
        if transform_discovery_scan_work_bound(bytes.len())
            .is_none_or(|n| n > limits.max_scan_work_bytes_per_input)
        {
            self.limited = true;
            return Ok(false);
        }
        let screen = screen_transform_recipes(bytes, limits.proposal_budget);
        // Root region count and byte limits are representable on a mapped
        // frame. Preserve that omission even if all admitted decodes are negative
        let limited = if root
            && let Some(trace) = &mut self.trace
            && (!self.contextual || trace.compact)
        {
            trace.region_coverage = screen.coverage;
            let omissions = screen.coverage.omissions;
            omissions
                != TransformRegionOmissions {
                    regions: omissions.regions,
                    region_bytes: omissions.region_bytes,
                    ..TransformRegionOmissions::default()
                }
        } else {
            !screen.coverage.complete
        };
        self.limited |= screen.omitted_candidates != 0 || limited;
        let recipes = screen.recipes;
        if !recipes.is_empty() {
            if let Some(reason) = self.block {
                self.limited = true;
                self.blocked = Some(reason);
                return Ok(false);
            }
            if self.trace.is_some() && !root {
                return Ok(true);
            }
        }
        self.check_recipes(bytes, depth, recipes)
    }

    fn check_recipes(
        &mut self,
        bytes: &[u8],
        depth: usize,
        recipes: Vec<l2_workbench::derivation::Recipe>,
    ) -> Result<bool, RecoveryExecutionError> {
        for recipe in recipes {
            if self.attempts == 0 || depth == 0 || self.remaining == 0 {
                self.limited = true;
                break;
            }
            self.attempts -= 1;
            let mut limits = self.policy.derivation_limits;
            limits.max_output_bytes = limits.max_output_bytes.min(PAGE_BYTES);
            limits.max_intermediate_bytes = limits.max_intermediate_bytes.min(2 * PAGE_BYTES);
            limits.max_work_bytes = limits.max_work_bytes.min(self.remaining);
            let Ok(output) = run_with_limits(bytes, &recipe, limits) else {
                self.limited = true;
                continue;
            };
            self.remaining = self
                .remaining
                .checked_sub(output.work_bytes)
                .ok_or(RecoveryError::InvariantFailure)?;
            if output.status != DerivationStatus::Completed {
                // A valid compressed file can expand beyond a page. Give it
                // the full analysis budget instead of losing it at the boundary
                if self.trace.is_some()
                    || output.steps.iter().any(|s| {
                        matches!(
                            s.status,
                            StepStatus::Failed {
                                error: StepFailure::OutputLimitExceeded { .. }
                                    | StepFailure::IntermediateBudgetExceeded { .. }
                                    | StepFailure::WorkBudgetExceeded { .. }
                                    | StepFailure::AllocationFailed
                            }
                        )
                    })
                {
                    return Ok(true);
                }
                continue;
            }
            let Some(left) = self
                .remaining
                .checked_sub(self.scan_cost(output.output.len())?)
            else {
                self.limited = true;
                continue;
            };
            self.remaining = left;
            if self.inspect(&output.output, depth - 1, false)? {
                return Ok(true);
            }
            if self.contextual
                && !self
                    .witnesses
                    .terminal(&recipe, self.fixed_width, &output.output)?
            {
                return Ok(true);
            }
            if let Some(trace) = &mut self.trace {
                trace.record(recipe, &output.output, output.work_bytes);
            }
        }
        Ok(false)
    }
}

fn mark(bitmap: &mut Vec<u8>, offset: usize, count: usize) -> Result<(), RecoveryError> {
    if bitmap.is_empty() {
        bitmap.resize(count.div_ceil(8), 0);
    }
    *bitmap
        .get_mut(offset / 8)
        .ok_or(RecoveryError::InvariantFailure)? |= 1 << (offset % 8);
    Ok(())
}

#[cfg(test)]
#[path = "../../../../tests/workbench/recovery_executor/frame_queue/scan.rs"]
mod tests;
