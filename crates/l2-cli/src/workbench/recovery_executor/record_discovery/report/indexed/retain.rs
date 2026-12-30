//! Bind selected occurrences to source mappings in the report transaction

use super::{
    IndexedRun, RecordCohortOrigin, RecordFrameInput, RecoveryError, RecoveryExecutionError,
    operational,
};
use crate::workbench::{
    framing_materialize::clip_mappings,
    recovery_executor::{
        evidence::add_transaction_links, record_discovery::report::RecordReportOutput,
    },
};
use l2_workbench::{
    carrier::discovery::mapped_node_with_supporting_mappings,
    evidence::{ByteMapping, Case, CheckedByteMappingCursor, EvidenceStatus},
    protocol::ByteRange,
};
use serde_json::json;
use std::collections::HashMap;

// Different frozen selectors can agree on some of the same occurrences
type Retained = HashMap<(u64, usize), u64>;

impl IndexedRun {
    fn retain(
        &self,
        case: &mut Case,
        retained: &mut Retained,
        application: &mut Vec<RecordFrameInput>,
    ) -> Result<(), RecoveryExecutionError> {
        if self.ordinals.is_empty() {
            return Ok(());
        }
        let mapped = mapped_node_with_supporting_mappings(case, self.input_node)
            .map_err(|source| operational("indexed record source mapping failed", source))?;
        let mappings: Vec<_> = mapped.mappings.into_iter().map(ByteMapping::from).collect();
        let mut cursor = CheckedByteMappingCursor::new(&mappings)?;
        let input_blob = case
            .node(self.input_node)
            .and_then(|node| node.blob.clone())
            .ok_or(RecoveryError::InvariantFailure)?;
        for &ordinal in &self.ordinals {
            let start = ordinal * self.frame_width;
            let end = start + self.frame_width;
            let key = (self.receipt_node, ordinal);
            let node_id = if let Some(&id) = retained.get(&key) {
                id
            } else {
                let bytes = case
                    .blob(&input_blob)
                    .and_then(|blob| blob.bytes.get(start..end))
                    .ok_or(RecoveryError::InvariantFailure)?
                    .to_vec();
                let clipped = clip_mappings(&mappings, &mut cursor, start..end)?;
                let id = case.add_mapped_bytes_node(
                    "record_application_frame",
                    &bytes,
                    &clipped,
                    json!({
                        "receipt_node":self.receipt_node, "input_node":self.input_node,
                        "frame_index":ordinal, "stream_start":start, "stream_end":end,
                    }),
                )?;
                add_transaction_links(
                    case,
                    id,
                    &[self.input_node, self.receipt_node],
                    "derived_from",
                    EvidenceStatus::Observed,
                    "This exact indexed interval was selected for record application",
                )?;
                retained.insert(key, id);
                id
            };
            let blob_id = case
                .node(node_id)
                .and_then(|node| node.blob.clone())
                .ok_or(RecoveryError::InvariantFailure)?;
            application.push(RecordFrameInput {
                node_id,
                blob_id,
                frame_index: ordinal,
                stream_range: ByteRange { start, end },
                ..self.template.clone()
            });
        }
        Ok(())
    }
}

impl RecordReportOutput {
    pub(in crate::workbench::recovery_executor::record_discovery::report) fn retain_indexed_inputs(
        &mut self,
        case: &mut Case,
        retained: &mut Retained,
    ) -> Result<(), RecoveryExecutionError> {
        let indexed = &self.analysis.indexed;
        if !indexed.individual {
            if !indexed.incomplete
                && indexed.selected > 0
                && self.analysis.result != super::STATUS_NO_CANDIDATES
            {
                let selector = self
                    .analysis
                    .family_selection
                    .as_ref()
                    .map(super::super::family::FamilySelection::selector);
                self.context.application_inputs = retain_runs(
                    case,
                    &self.context.application_inputs,
                    &indexed.runs,
                    selector,
                    &self.context.key.origin,
                )?
                .into();
            }
            return Ok(());
        }
        let mut application = Vec::new();
        application
            .try_reserve_exact(self.context.application_inputs.len() + indexed.selected)
            .map_err(|source| {
                operational("indexed record application allocation failed", source)
            })?;
        retained
            .try_reserve(indexed.selected)
            .map_err(|source| operational("indexed record lookup allocation failed", source))?;
        application.extend(self.context.application_inputs.iter().cloned());
        for run in &indexed.runs {
            run.retain(case, retained, &mut application)?;
        }
        RecordFrameInput::sort_cohort(&mut application, &self.context.key.origin);
        self.context.application_inputs = application.into();
        Ok(())
    }
}

// Replace all observations from one receipt, including any promoted frames, with
// one selector over the original bytes. Assembly replays the predicate in order
// and parses each matching frame independently, including a malformed sibling
fn retain_runs(
    case: &mut Case,
    members: &[RecordFrameInput],
    runs: &[IndexedRun],
    selector: Option<(ByteRange, &[u8])>,
    origin: &RecordCohortOrigin,
) -> Result<Vec<RecordFrameInput>, RecoveryExecutionError> {
    use crate::workbench::records::service::RecordRun;
    let mut application = Vec::new();
    application
        .try_reserve(members.len() + runs.len())
        .map_err(|source| operational("record run allocation failed", source))?;
    let mut by_receipt = HashMap::new();
    by_receipt
        .try_reserve(runs.len())
        .map_err(|source| operational("record selection index allocation failed", source))?;
    for run in runs.iter().filter(|run| run.selected != 0) {
        by_receipt.insert(run.receipt_node, run.selected);
    }
    for member in members {
        if let Some(count) = by_receipt.get_mut(&member.receipt_node_id) {
            *count += 1;
        } else {
            application.push(member.clone());
        }
    }
    for run in runs {
        let Some(&selected) = by_receipt.get(&run.receipt_node) else {
            continue;
        };
        let blob_id = case
            .node(run.input_node)
            .and_then(|node| node.blob.clone())
            .ok_or(RecoveryError::InvariantFailure)?;
        let projection = RecordRun {
            input_node: run.input_node,
            receipt_node: run.receipt_node,
            frame_width: run.frame_width,
            frame_count: run.end_frame,
            selected,
            selector: selector.map(|(range, value)| (range, value.to_vec())),
        };
        let node_id = case.add_node(
            RecordRun::KIND,
            Some(&blob_id),
            Vec::new(),
            json!(projection),
        )?;
        add_transaction_links(
            case,
            node_id,
            &[run.input_node, run.receipt_node],
            "derived_from",
            EvidenceStatus::Observed,
            "The frozen selector addresses independent frames in the original ordered run",
        )?;
        let end = run.frame_width * run.end_frame;
        application.push(RecordFrameInput {
            node_id,
            blob_id,
            frame_index: 0,
            byte_length: end,
            stream_range: ByteRange { start: 0, end },
            ..run.template.clone()
        });
    }
    RecordFrameInput::sort_cohort(&mut application, origin);
    Ok(application)
}

#[cfg(test)]
#[path = "../../../../../../tests/workbench/recovery_record_discovery/ordering.rs"]
mod ordering_tests;
