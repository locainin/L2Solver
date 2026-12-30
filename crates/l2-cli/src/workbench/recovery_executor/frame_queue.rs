//! Resumable round-robin analysis of fixed-width frame occurrences

mod scan;
pub(super) use scan::TerminalChecks;
mod store;

use super::{
    DERIVED_REASON, Executor, RecoveryCandidateId, RecoveryError, RecoveryExecutionError,
    RecoveryOmission, RecoveryTask,
    evidence::{CaseEvidenceStop, add_transaction_links, case_evidence_quota},
    framing::framing_materialization_error,
};
use crate::workbench::framing_materialize::{self, PAGE_BYTES};
use l2_workbench::{
    evidence::{EvidenceError, EvidenceStatus},
    recovery::{BudgetCheck, RecoveryCandidateState, RecoveryResult},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashSet, VecDeque};

#[derive(Default, Deserialize)]
#[serde(transparent)]
pub(super) struct FrameQueue {
    pending: VecDeque<Partition>,
    #[serde(skip)]
    active: Option<store::Store>,
    #[serde(skip)]
    pub(super) selection: framing_materialize::SelectionCache,
}

// Keep the exact same receipt and half-open interval across the handoff from
// frame analysis to record discovery, including any promoted exceptions
#[derive(Serialize)]
pub(super) struct RecordInterval {
    pub(super) input_node: u64,
    pub(super) receipt_node: u64,
    pub(super) first_frame: usize,
    pub(super) end_frame: usize,
    pub(super) promoted: usize,
}

impl RecordInterval {
    // Decoded bytes have a source identity but no direct packet range. Only
    // descend through older inputs, so a corrupt reference cannot form a cycle
    fn capture_source(&self, case: &l2_workbench::evidence::Case) -> Option<String> {
        let mut node = case.node(self.input_node)?;
        loop {
            let key = match node.kind.as_str() {
                "decoding_output" => "source_input_node",
                "custom_protocol_frame" => "input_node",
                _ => return node.ranges.first().map(|range| range.source.clone()),
            };
            let parent = node.details.get(key)?.as_u64()?;
            node = case.node(parent).filter(|input| input.id < node.id)?;
        }
    }

    pub(super) fn omission(
        &self,
        case: &l2_workbench::evidence::Case,
        eligible: bool,
    ) -> RecoveryOmission {
        let count = self.end_frame - self.first_frame - self.promoted;
        let source_id = self.capture_source(case);
        let examples = vec![json!(self)];
        if eligible {
            RecoveryOmission::RecordDiscoveryLearningSample {
                source_id,
                unsampled_frames: count,
                examples,
                reason_counts: [("learning_paged_context".into(), count)].into(),
            }
        } else {
            RecoveryOmission::RecordDiscoveryInputs {
                source_id,
                omitted_frames: count,
                examples,
                reason_counts: [("paged_record_context".into(), count)].into(),
            }
        }
    }
}

// The immutable framing receipt owns the input and its page digests. A checkpoint
// owns just one cursor per live partition, independent of its occurrence count
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Partition {
    parent: RecoveryCandidateId,
    input: u64,
    receipt: u64,
    width: usize,
    prefix: usize,
    next: usize,
    end: usize,
    promoted: usize,
    negatives: usize,
    #[serde(default)]
    checked_frames: usize,
    #[serde(default)]
    checked_outputs: usize,
    inconclusive: usize,
}

impl FrameQueue {
    pub(super) fn push(
        &mut self,
        parent: RecoveryCandidateId,
        input: u64,
        receipt: u64,
        width: usize,
        prefix: usize,
        deferred: usize,
    ) -> Result<(), RecoveryError> {
        let end = prefix
            .checked_add(deferred)
            .ok_or(RecoveryError::InvariantFailure)?;
        self.pending
            .try_reserve(1)
            .map_err(|_| RecoveryError::AllocationFailed)?;
        self.pending.push_back(Partition {
            parent,
            input,
            receipt,
            width,
            prefix,
            next: prefix,
            end,
            promoted: 0,
            negatives: 0,
            checked_frames: 0,
            checked_outputs: 0,
            inconclusive: 0,
        });
        Ok(())
    }

    pub(super) fn is_empty(&self) -> bool {
        self.active.is_none() && self.pending.is_empty()
    }

    pub(super) fn validate(&self, executor: &Executor<'_>) -> Result<(), RecoveryError> {
        let mut receipts = HashSet::new();
        if self.pending.len() > executor.case.node_limit()
            || self.pending.iter().any(|part| {
                !receipts.insert(part.receipt)
                    || !part.valid(executor)
                    || !part.matches_source(executor)
            })
        {
            return Err(RecoveryError::InvalidCheckpoint);
        }
        // Every paged receipt from this execution must have exactly one owner:
        // a live cursor, a completed analysis or an explicit blocked interval
        for node in executor
            .case
            .nodes()
            .iter()
            .filter(|n| n.kind == "framing_analysis")
        {
            let id = node
                .details
                .get("receipt_node")
                .and_then(serde_json::Value::as_u64)
                .ok_or(RecoveryError::InvalidCheckpoint)?;
            if !receipts.insert(id) {
                return Err(RecoveryError::InvalidCheckpoint);
            }
        }
        for omission in &executor.omissions {
            if let RecoveryOmission::PagedFrameAnalysis { receipt_node, .. } = omission
                && !receipts.insert(*receipt_node)
            {
                return Err(RecoveryError::InvalidCheckpoint);
            }
        }
        for id in executor.framing_selection_bases.keys() {
            let candidate = executor
                .coordinator
                .candidate(*id)
                .ok_or(RecoveryError::InvalidCheckpoint)?;
            if let RecoveryCandidateState::Finished {
                result: RecoveryResult::Derived { evidence_node_id },
                ..
            } = candidate.state()
            {
                let node = executor
                    .case
                    .node(*evidence_node_id)
                    .ok_or(RecoveryError::InvalidCheckpoint)?;
                if node.details.get("individually_materialized").is_some()
                    && !receipts.contains(evidence_node_id)
                {
                    return Err(RecoveryError::InvalidCheckpoint);
                }
            }
        }
        Ok(())
    }
}

impl Partition {
    fn bytes<'a>(&self, case: &'a l2_workbench::evidence::Case) -> Option<&'a [u8]> {
        let node = case.node(self.input)?;
        let blob = case.blob(node.blob.as_deref()?)?;
        Some(&blob.bytes)
    }

    fn valid(&self, executor: &Executor<'_>) -> bool {
        let Some(node) = executor.case.node(self.receipt) else {
            return false;
        };
        let Some(candidate) = executor.coordinator.candidate(self.parent) else {
            return false;
        };
        let RecoveryTask::MaterializeFraming(rule) = candidate.task() else {
            return false;
        };
        let receipt_matches = match self.width {
            1 => {
                self.prefix == 0
                    && node.kind == "paged_framing_receipt"
                    && node.details.get("distinct_contents").is_none()
                    && node
                        .details
                        .get("record_eligibility")
                        .is_some_and(|value| value == "no_disjoint_identifier_and_sequence")
            }
            2..=PAGE_BYTES => node.kind == "custom_protocol_framing_receipt",
            _ => false,
        };
        receipt_matches
            && self.checked_frames <= self.negatives
            && self.checked_frames <= self.checked_outputs
            && self.checked_outputs <= self.checked_frames.saturating_mul(32)
            && self.next < self.end
            && self.prefix <= self.next
            && (self.next == self.prefix || self.next.is_multiple_of(PAGE_BYTES / self.width))
            && self
                .promoted
                .checked_add(self.negatives)
                .and_then(|v| v.checked_add(self.inconclusive))
                == Some(self.next - self.prefix)
            && node
                .details
                .get("frame_width")
                .is_some_and(|v| *v == self.width)
            && node
                .details
                .get("input_node")
                .is_some_and(|v| *v == self.input)
            && node
                .details
                .get("frame_count")
                .is_some_and(|v| *v == self.end)
            && node
                .details
                .get("individually_materialized")
                .is_some_and(|v| *v == self.prefix)
            && self
                .bytes(executor.case)
                .is_some_and(|bytes| bytes.len() / self.width == self.end)
            && node.details.get("framing_rule") == Some(&json!(rule))
            && matches!(candidate.state(), RecoveryCandidateState::Finished{result: RecoveryResult::Derived{evidence_node_id},..} if *evidence_node_id==self.receipt)
    }

    // A restored checkpoint must prove its stride against immutable source bytes
    // Active pages can rely on that proof without re-reading the run on every step
    fn matches_source(&self, executor: &Executor<'_>) -> bool {
        let Ok(RecoveryTask::MaterializeFraming(rule)) = self.task(executor) else {
            return false;
        };
        let Some(input) = executor.case.node(self.input) else {
            return false;
        };
        let bytes = match input.kind.as_str() {
            "tcp_byte_run" => self.bytes(executor.case),
            "decoding_output" => framing_materialize::contextual_bytes(executor.case, input)
                .ok()
                .map(|(_, bytes)| bytes),
            _ => None,
        };
        let Some(receipt) = executor.case.node(self.receipt) else {
            return false;
        };
        let digest = input
            .blob
            .as_deref()
            .and_then(|id| id.strip_prefix("sha256:"));
        bytes.is_some_and(|bytes| {
            framing_materialize::indexed_width(bytes, &rule) == Some(self.width)
                && (self.width == 1
                    || crate::workbench::records::service::RecordRun::matches_layout(
                        &receipt.details,
                        self.width,
                        self.end,
                        bytes.len(),
                    ))
                && receipt
                    .details
                    .get("input_length")
                    .is_some_and(|v| *v == bytes.len())
                && receipt
                    .details
                    .get("input_sha256")
                    .and_then(serde_json::Value::as_str)
                    == digest
        })
    }

    fn task(&self, executor: &Executor<'_>) -> Result<RecoveryTask, RecoveryError> {
        executor
            .coordinator
            .candidate(self.parent)
            .map(|c| c.task().clone())
            .ok_or(RecoveryError::InvariantFailure)
    }

    const fn limited(&self) -> RecoveryOmission {
        RecoveryOmission::FrameTransformLimit {
            receipt_node: self.receipt,
            first_frame: self.prefix,
            end_frame: self.next,
            inconclusive: self.inconclusive,
        }
    }

    fn record_unmaterialized(
        &self,
        case: &l2_workbench::evidence::Case,
        omissions: &mut Vec<RecoveryOmission>,
    ) {
        // Single-byte partitions cannot contain disjoint identifier and
        // sequence fields, regardless of whether they used representatives
        if self.width == 1 {
            return;
        }
        let omitted = self.end - self.prefix - self.promoted;
        if omitted == 0 {
            return;
        }
        let interval = RecordInterval {
            input_node: self.input,
            receipt_node: self.receipt,
            first_frame: self.prefix,
            end_frame: self.end,
            promoted: self.promoted,
        };
        omissions.push(interval.omission(case, false));
    }

    fn report_remaining(
        &self,
        case: &l2_workbench::evidence::Case,
        records: bool,
        omissions: &mut Vec<RecoveryOmission>,
    ) {
        if records {
            self.record_unmaterialized(case, omissions);
        }
        if self.inconclusive > 0 {
            omissions.push(self.limited());
        }
        omissions.push(RecoveryOmission::PagedFrameAnalysis {
            input_node: self.input,
            receipt_node: self.receipt,
            analyzed_prefix: self.next,
            deferred: self.end - self.next,
        });
    }
}

impl Executor<'_> {
    pub(super) fn advance_frame_queue(
        &mut self,
        evidence_stop: &mut Option<CaseEvidenceStop>,
    ) -> Result<bool, RecoveryExecutionError> {
        let Some(mut part) = self.frame_queue.first(&self.policy.temporary_parent)? else {
            return Ok(false);
        };
        // The working database is disposable. Never let a damaged row direct
        // indexing arithmetic, suppress a range or name unrelated evidence
        if !part.valid(self) {
            return Err(RecoveryError::InvalidCheckpoint.into());
        }
        let prior = part.next;
        let page_size = PAGE_BYTES / part.width;
        let stop = part.end.min((part.next / page_size + 1) * page_size);
        let Some(page) = self.scan_frames(&part, stop)? else {
            self.frame_queue.advance(&part, prior, false)?;
            part.report_remaining(self.case, self.plan.discover_records, &mut self.omissions);
            return Ok(true);
        };
        let nodes = match self.publish_frame_page(&part, stop, &page) {
            Ok(nodes) => nodes,
            Err(error @ RecoveryExecutionError::Evidence(EvidenceError::Memory(_))) => {
                // The transaction rolled back. Keep the old cursor so the
                // scheduler accounts for this page and all unvisited siblings
                *evidence_stop = Some(self.stop_after_case_evidence_error(part.parent, error)?);
                return Ok(true);
            }
            Err(RecoveryExecutionError::Evidence(error)) => {
                let Some((resource, limit, used)) = case_evidence_quota(self.case, &error) else {
                    return Err(error.into());
                };
                self.omissions.push(RecoveryOmission::ResourceExhausted {
                    task: part.task(self)?,
                    input_node_ids: vec![part.input],
                    resource,
                    limit,
                    used,
                    requested: 1,
                });
                self.frame_queue.advance(&part, prior, false)?;
                part.report_remaining(self.case, self.plan.discover_records, &mut self.omissions);
                return Ok(true);
            }
            Err(error) => return Err(error),
        };
        if !nodes.is_empty() {
            if self.node_kind(part.input)? == "decoding_output" {
                let RecoveryTask::MaterializeFraming(rule) = part.task(self)? else {
                    return Err(RecoveryError::InvariantFailure.into());
                };
                self.register_derived_frames(part.parent, part.input, part.receipt, &nodes, &rule)?;
            }
            self.enqueue_framed_children(part.parent, &nodes, None)?;
        }
        part.negatives += stop - part.next - nodes.len() - page.inconclusive;
        part.inconclusive += page.inconclusive;
        part.checked_frames += page.checked_frames;
        part.checked_outputs += page.checked.len();
        part.next = stop;
        part.promoted += nodes.len();
        self.frame_queue.advance(&part, prior, stop < part.end)?;
        if stop == part.end && part.inconclusive != 0 {
            self.omissions.push(part.limited());
        }
        if stop == part.end && self.plan.discover_records {
            // Independent byte checks do not establish contextual record coverage
            part.record_unmaterialized(self.case, &mut self.omissions);
        }
        Ok(true)
    }

    fn publish_frame_page(
        &mut self,
        part: &Partition,
        stop: usize,
        page: &scan::Page,
    ) -> Result<Vec<u64>, RecoveryExecutionError> {
        if page.selected.is_empty()
            && page.gaps.is_empty()
            && page.checked_frames == 0
            && stop != part.end
        {
            return Ok(Vec::new());
        }
        let transforms = self.plan.discover_transforms;
        let export = !self.snapshot_candidates;
        self.case_transaction(|case| {
            let nodes = framing_materialize::retain_selected(
                case,
                part.input,
                part.receipt,
                part.width,
                &page.selected,
            )
            .map_err(framing_materialization_error)?;
            for &node in &nodes {
                add_transaction_links(
                    case,
                    node,
                    &[part.receipt],
                    "derived_from",
                    EvidenceStatus::Observed,
                    DERIVED_REASON,
                )?;
            }
            page.retain_dispositions(case,part,stop,export)?;
            if stop == part.end {
                let promoted = part.promoted + nodes.len();
                let inconclusive = part.inconclusive + page.inconclusive;
                let mut details = json!({
                    "version":1,"input_node":part.input,"receipt_node":part.receipt,
                    "first_frame":part.prefix,"end_frame":stop,"frame_width":part.width,
                    "content_negative":stop-part.prefix-promoted-inconclusive,"inconclusive":inconclusive,"scheduled_children":promoted,
                    "transform_discovery":transforms,
                });
                let checked=part.checked_frames + page.checked_frames;
                if checked > 0 {
                    let fields=details.as_object_mut().ok_or(RecoveryError::InvariantFailure)?;
                    fields.insert("checked_frames".into(),json!(checked));
                    fields.insert("checked_outputs".into(),json!(part.checked_outputs+page.checked.len()));
                }
                let receipt=case.add_node("framing_analysis",None,Vec::new(),details)?;
                add_transaction_links(
                    case,
                    receipt,
                    &[part.receipt],
                    "analyzed_frames",
                    EvidenceStatus::Observed,
                    "The exact indexed interval was checked for embedded and structural candidates",
                )?;
            }
            Ok(nodes)
        })
    }
}

impl scan::Page {
    fn retain_dispositions(
        &self,
        case: &mut l2_workbench::evidence::Case,
        part: &Partition,
        stop: usize,
        export: bool,
    ) -> Result<(), RecoveryExecutionError> {
        // At most 4096 bits per mask. Recipes and output bytes belong to
        // the retained report blob, independently of the node-detail limit
        if self.checked_frames != 0 {
            let data = serde_json::to_vec(&self.checked).map_err(|source| {
                RecoveryExecutionError::Operational {
                    stage: super::RecoveryStage::MaterializeFraming,
                    source: Box::new(source),
                }
            })?;
            let details = json!({
                "version":1,"input_node":part.input,"receipt_node":part.receipt,
                "representation":"json_blob", "first_frame":part.next,"frame_count":stop-part.next,
                "checked_frames":self.checked_frames,"checked_outputs":self.checked.len(),
                "encoding":"bitmap_lsb0","bitmap_hex":l2_core::hex::encode_hex(&self.checked_bitmap),
            });
            let node = if export {
                case.add_export_receipt_node("framing_transform_page", &data, details)?
            } else {
                case.add_bytes_node("framing_transform_page", &data, Vec::new(), details)?
            };
            add_transaction_links(
                case,
                node,
                &[part.receipt],
                "checked_transforms",
                EvidenceStatus::Observed,
                "Each marked frame has a retained recipe, exact terminal output and charged work",
            )?;
        }
        if !self.gaps.is_empty() {
            let mut details = json!({
                "version":1, "receipt_node":part.receipt, "first_frame":part.next,
                "frame_count":stop - part.next, "encoding":"bitmap_lsb0",
                "bitmap_hex":l2_core::hex::encode_hex(&self.gaps),
                "inconclusive":self.inconclusive,
            });
            if let Some(reason) = self.reason {
                let fields = details
                    .as_object_mut()
                    .ok_or(RecoveryError::InvariantFailure)?;
                fields.insert("blocked_reason".into(), json!(reason));
                fields.insert(
                    "blocked_bitmap_hex".into(),
                    json!(l2_core::hex::encode_hex(&self.blocked)),
                );
            }
            let gaps = case.add_node("framing_search_gaps", None, Vec::new(), details)?;
            add_transaction_links(
                case,
                gaps,
                &[part.receipt],
                "unfinished_transforms",
                EvidenceStatus::Unresolved,
                "Each set bit identifies a frame whose transform search did not finish",
            )?;
        }
        Ok(())
    }
}
