//! Recursive artifact expansion engine, budgets, and error model

mod model;

#[cfg(test)]
pub(in crate::workbench) use model::ExpansionFailureKind;
pub(super) use model::WorkItem;
pub(in crate::workbench) use model::{
    CandidateMode, CandidateRejection, ExpansionError, ExpansionLimits, ExpansionOutcome,
};

use super::super::{file_signatures, load, selected};
use super::{archive, der, png};
use crate::arguments::ExpandArgs;
use l2_workbench::{
    artifact::PNG_SIGNATURE,
    evidence::{Case, Edge, EvidenceStatus, MAX_NODES},
    job::MemoryBudget,
};
use model::{ChargedInput, is_zip};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    error::Error,
    io::Write,
};

pub(in crate::workbench) const ZIP_MEMBER_NAME_PREVIEW_BYTES: usize = 128;

// One service owns shared budgets while candidate-local parser state resets
pub(in crate::workbench) struct ExpansionService<'a> {
    pub(super) case: &'a mut Case,
    pub(super) memory: Option<&'a MemoryBudget>,
    pub(super) limits: ExpansionLimits,
    queue: VecDeque<WorkItem>,
    parsed_blobs: HashMap<String, u64>,
    created_objects: usize,
    max_objects: usize,
    retained_bytes: usize,
    zip_work_remaining: usize,
    work_remaining: Option<usize>,
    work_used: usize,
    case_blob_bytes: usize,
    pub(super) complete: bool,
    rejections: Vec<CandidateRejection>,
}

pub(in crate::workbench) fn run(
    args: &ExpandArgs,
    output: &mut impl Write,
) -> Result<bool, Box<dyn Error>> {
    let mut case = load(&args.case)?;
    let input_length = selected::bytes(&case, args.node)?.1.len();
    if input_length > args.max_input_bytes.get() {
        return Err(format!(
            "selected artifact has {input_length} bytes; maximum is {}",
            args.max_input_bytes
        )
        .into());
    }
    let complete = {
        let mut expansion = ExpansionService::new(&mut case, ExpansionLimits::from(args), None);
        let outcome = expansion.expand_selected(args.node)?;
        outcome.complete && expansion.case().collection_complete()
    };
    case.write_json(output)?;
    Ok(complete)
}

impl<'a> ExpansionService<'a> {
    pub(in crate::workbench) fn new(
        case: &'a mut Case,
        limits: ExpansionLimits,
        memory: Option<&'a MemoryBudget>,
    ) -> Self {
        let case_blob_bytes = case.blobs().iter().fold(0_usize, |total, blob| {
            total.saturating_add(blob.bytes.len())
        });
        let available_nodes = MAX_NODES.saturating_sub(case.nodes().len());
        Self {
            case,
            memory,
            limits,
            queue: VecDeque::new(),
            parsed_blobs: HashMap::new(),
            created_objects: 0,
            max_objects: limits.objects.min(available_nodes),
            retained_bytes: 0,
            zip_work_remaining: limits.zip_work_bytes,
            work_remaining: None,
            work_used: 0,
            case_blob_bytes,
            complete: true,
            rejections: Vec::new(),
        }
    }

    pub(in crate::workbench) const fn case(&self) -> &Case {
        self.case
    }

    pub(in crate::workbench) fn expand_selected(
        &mut self,
        node: u64,
    ) -> Result<ExpansionOutcome, ExpansionError> {
        self.expand_candidate(node, CandidateMode::StrictSelected, 0, None, true)
    }

    #[cfg(test)]
    pub fn probe_candidate(&mut self, node: u64) -> Result<ExpansionOutcome, ExpansionError> {
        self.probe_candidate_at(node, 0)
    }

    /// Probe an artifact at its absolute recovery depth
    #[cfg(test)]
    pub(in crate::workbench) fn probe_candidate_at(
        &mut self,
        node: u64,
        start_depth: usize,
    ) -> Result<ExpansionOutcome, ExpansionError> {
        self.expand_candidate(
            node,
            CandidateMode::SpeculativeProbe,
            start_depth,
            None,
            true,
        )
    }

    /// Expand one candidate layer within the coordinator's remaining work allowance
    pub(in crate::workbench) fn probe_candidate_at_with_work(
        &mut self,
        node: u64,
        start_depth: usize,
        work_bytes: usize,
    ) -> Result<ExpansionOutcome, ExpansionError> {
        self.expand_candidate(
            node,
            CandidateMode::SpeculativeProbe,
            start_depth,
            Some(work_bytes),
            false,
        )
    }

    fn expand_candidate(
        &mut self,
        node: u64,
        mode: CandidateMode,
        start_depth: usize,
        work_limit: Option<usize>,
        recursive: bool,
    ) -> Result<ExpansionOutcome, ExpansionError> {
        let initial_node_count = self.case.nodes().len();
        // Keep cumulative limits while clearing the previous candidate's worklist
        self.queue.clear();
        self.parsed_blobs.clear();
        self.rejections.clear();
        self.work_remaining = work_limit;
        self.work_used = 0;
        self.complete = true;
        self.queue.push_back(WorkItem {
            node,
            depth: start_depth,
            root: true,
        });
        self.execute(mode, recursive)?;

        // New evidence is appended, so this suffix is the exact result of this call
        let added_nodes = self
            .case
            .nodes()
            .get(initial_node_count..)
            .ok_or("case node count decreased during expansion")?;
        let mut created_nodes = Vec::new();
        created_nodes
            .try_reserve(added_nodes.len())
            .map_err(ExpansionError::resource)?;
        created_nodes.extend(added_nodes.iter().map(|node| node.id));
        Ok(ExpansionOutcome {
            created_nodes,
            complete: self.complete,
            rejections: std::mem::take(&mut self.rejections),
            work_bytes: self.work_used,
        })
    }

    fn execute(&mut self, mode: CandidateMode, recursive: bool) -> Result<(), ExpansionError> {
        while let Some(item) = self.queue.pop_front() {
            self.execute_item(item, mode, recursive)?;
        }
        Ok(())
    }

    fn execute_item(
        &mut self,
        item: WorkItem,
        mode: CandidateMode,
        recursive: bool,
    ) -> Result<(), ExpansionError> {
        if !recursive && !item.root {
            return Ok(());
        }
        let Some((blob, bytes)) = self.input_for_item(item)? else {
            return Ok(());
        };
        let digest = blob.strip_prefix("sha256:").map(str::to_owned);
        self.parsed_blobs.insert(blob, item.node);
        self.parse_item(item, mode, &bytes.bytes, digest.as_deref())
    }

    fn input_for_item(
        &mut self,
        item: WorkItem,
    ) -> Result<Option<(String, ChargedInput)>, ExpansionError> {
        if item.depth > self.limits.depth {
            self.omit(
                item.node,
                "depth_limit",
                &json!({"depth":item.depth,"maximum":self.limits.depth}),
            )?;
            return Ok(None);
        }
        let (node, raw_bytes) = selected::bytes(self.case, item.node)?;
        let blob = node
            .blob
            .clone()
            .ok_or("artifact input node has no retained byte blob")?;
        if raw_bytes.len() > self.limits.input_bytes {
            self.omit(
                item.node,
                "input_byte_limit",
                &json!({"length":raw_bytes.len(),"maximum":self.limits.input_bytes}),
            )?;
            return Ok(None);
        }
        // Check parsed_blobs before reserving memory and cloning the input bytes
        if let Some(canonical) = self.parsed_blobs.get(&blob).copied() {
            if canonical != item.node {
                self.edge(
                    item.node,
                    canonical,
                    "same_bytes_as",
                    EvidenceStatus::Observed,
                    "Both nodes reference the same content-addressed byte blob",
                )?;
            }
            return Ok(None);
        }
        let charged = self.charge_input_bytes(raw_bytes)?;
        Ok(Some((blob, charged)))
    }

    fn parse_item(
        &mut self,
        item: WorkItem,
        mode: CandidateMode,
        bytes: &[u8],
        blob_sha256: Option<&str>,
    ) -> Result<(), ExpansionError> {
        let parsed = if bytes.starts_with(&PNG_SIGNATURE) {
            png::expand(self, item, bytes)
        } else if is_zip(bytes) {
            archive::expand(self, item, bytes)
        } else if der::try_expand(self, item, bytes)? {
            Ok(())
        } else {
            if item.root {
                let owned_digest;
                let sha256 = if let Some(digest) = blob_sha256 {
                    digest
                } else {
                    owned_digest = l2_workbench::sha256(bytes);
                    &owned_digest
                };
                self.reference_node(
                    "artifact_structure_unresolved",
                    item.node,
                    json!({
                        "input_node":item.node,
                        "length":bytes.len(),
                        "sha256":sha256,
                        "reason":"no supported complete structure matched at byte zero"
                    }),
                )?;
            }
            Ok(())
        };
        self.record_parse_result(item, mode, parsed)?;
        self.add_signature_observations(item.node, bytes)?;
        Ok(())
    }

    fn record_parse_result(
        &mut self,
        item: WorkItem,
        mode: CandidateMode,
        parsed: Result<(), ExpansionError>,
    ) -> Result<(), ExpansionError> {
        match parsed {
            Ok(()) => Ok(()),
            Err(ExpansionError::Rejected(rejection)) => {
                // Explicit selection propagates a root rejection; probes retain it as evidence
                if item.root && mode == CandidateMode::StrictSelected {
                    return Err(ExpansionError::Rejected(rejection));
                }
                self.parse_issue(&rejection)?;
                self.rejections
                    .try_reserve(1)
                    .map_err(ExpansionError::resource)?;
                self.rejections.push(rejection);
                Ok(())
            }
            Err(error @ (ExpansionError::Failure(_) | ExpansionError::Memory(_))) => Err(error),
        }
    }

    pub(super) fn enqueue(&mut self, node: u64, depth: usize) {
        self.queue.push_back(WorkItem {
            node,
            depth,
            root: false,
        });
    }

    pub(super) fn reference_node(
        &mut self,
        kind: &str,
        parent: u64,
        details: Value,
    ) -> Result<Option<u64>, Box<dyn Error>> {
        if !self.reserve_object()? {
            return Ok(None);
        }
        let blob = self
            .case
            .node(parent)
            .and_then(|node| node.blob.as_deref())
            .map(str::to_owned)
            .ok_or("artifact parent has no retained byte blob")?;
        Ok(Some(self.case.add_node(
            kind,
            Some(&blob),
            Vec::new(),
            details,
        )?))
    }

    pub(super) fn byte_node(
        &mut self,
        kind: &str,
        parent: u64,
        bytes: &[u8],
        details: Value,
    ) -> Result<Option<u64>, Box<dyn Error>> {
        self.add_byte_node(kind, parent, bytes, details, true)
    }

    /// Retain bytes whose extraction work was already charged (e.g., ZIP members)
    pub(super) fn precharged_byte_node(
        &mut self,
        kind: &str,
        parent: u64,
        bytes: &[u8],
        details: Value,
    ) -> Result<Option<u64>, Box<dyn Error>> {
        self.add_byte_node(kind, parent, bytes, details, false)
    }

    fn add_byte_node(
        &mut self,
        kind: &str,
        parent: u64,
        bytes: &[u8],
        details: Value,
        charge_work: bool,
    ) -> Result<Option<u64>, Box<dyn Error>> {
        if !self.reserve_object()? {
            return Ok(None);
        }
        let blob_id = format!("sha256:{}", l2_workbench::sha256(bytes));
        if self.case.blob(&blob_id).is_some() {
            // Reuse the existing blob ID without re-hashing through add_bytes_node
            return Ok(Some(self.case.add_node(
                kind,
                Some(&blob_id),
                Vec::new(),
                details,
            )?));
        }
        let next_operation_bytes = self
            .retained_bytes
            .checked_add(bytes.len())
            .ok_or("artifact retained-byte accounting overflow")?;
        let next_case_bytes = self
            .case_blob_bytes
            .checked_add(bytes.len())
            .ok_or("case blob-byte accounting overflow")?;
        if next_operation_bytes > self.limits.retained_bytes
            || self
                .case
                .blob_byte_limit()
                .is_some_and(|maximum| next_case_bytes > maximum)
        {
            // Give the reserved object slot to the omission record
            self.created_objects = self.created_objects.saturating_sub(1);
            self.omit(
                parent,
                "retained_byte_limit",
                &json!({
                    "candidate_length":bytes.len(),
                    "operation_bytes_before":self.retained_bytes,
                    "operation_maximum":self.limits.retained_bytes,
                    "case_bytes_before":self.case_blob_bytes,
                    "case_maximum":self.case.blob_byte_limit()
                }),
            )?;
            return Ok(None);
        }
        if charge_work && !self.spend_work(bytes.len())? {
            // Give the reserved object slot to the omission record
            self.created_objects = self.created_objects.saturating_sub(1);
            self.omit(parent, "work_byte_limit", &json!({"requested":bytes.len()}))?;
            return Ok(None);
        }
        self.retained_bytes = next_operation_bytes;
        self.case_blob_bytes = next_case_bytes;
        Ok(Some(self.case.add_bytes_node(
            kind,
            bytes,
            Vec::new(),
            details,
        )?))
    }

    pub(super) fn limit_zip_work(&self) -> usize {
        self.work_remaining
            .map_or(self.zip_work_remaining, |remaining| {
                self.zip_work_remaining.min(remaining)
            })
    }

    pub(super) fn retain_zip_work(&mut self, used: usize) -> Result<(), ExpansionError> {
        self.zip_work_remaining = self
            .zip_work_remaining
            .checked_sub(used)
            .ok_or("ZIP operation exceeded its remaining work budget")?;
        if !self.spend_work(used)? {
            return Err("ZIP parser exceeded its shared recovery work allowance".into());
        }
        Ok(())
    }

    fn spend_work(&mut self, bytes: usize) -> Result<bool, ExpansionError> {
        if let Some(remaining) = self.work_remaining.as_mut() {
            if bytes > *remaining {
                return Ok(false);
            }
            *remaining -= bytes;
        }
        self.work_used = self
            .work_used
            .checked_add(bytes)
            .ok_or("expansion work byte count overflowed")?;
        Ok(true)
    }

    pub(super) fn edge(
        &mut self,
        from: u64,
        to: u64,
        relation: &str,
        status: EvidenceStatus,
        reason: &str,
    ) -> Result<(), Box<dyn Error>> {
        self.case.add_edge(Edge {
            from,
            to,
            relation: relation.to_owned(),
            status,
            reason: reason.to_owned(),
        })?;
        Ok(())
    }

    pub(super) fn omit(
        &mut self,
        parent: u64,
        reason: &str,
        facts: &Value,
    ) -> Result<(), Box<dyn Error>> {
        self.complete = false;
        self.case.mark_incomplete(
            "Artifact expansion omitted one or more objects under an explicit resource or format limit",
        )?;
        let Some(issue) = self.reference_node(
            "artifact_expansion_omission",
            parent,
            json!({"parent_node":parent,"reason":reason,"facts":facts}),
        )?
        else {
            return Ok(());
        };
        self.edge(
            parent,
            issue,
            "omitted_child",
            EvidenceStatus::Unresolved,
            "The retained parent establishes the candidate bytes, but the recorded limit prevented complete expansion",
        )
    }

    fn parse_issue(&mut self, rejection: &CandidateRejection) -> Result<(), Box<dyn Error>> {
        let bounded_message: String = rejection.message.chars().take(512).collect();
        let Some(issue) = self.reference_node(
            "artifact_parse_issue",
            rejection.node,
            json!({
                "parent_node":rejection.node,
                "format":rejection.format,
                "error":bounded_message
            }),
        )?
        else {
            return Ok(());
        };
        self.edge(
            rejection.node,
            issue,
            "failed_to_parse",
            EvidenceStatus::ConstraintFailed,
            "Candidate bytes begin with the format marker but fail that format's structural checks",
        )
    }

    fn reserve_object(&mut self) -> Result<bool, Box<dyn Error>> {
        if self.created_objects < self.max_objects {
            self.created_objects += 1;
            return Ok(true);
        }
        self.complete = false;
        self.case.mark_incomplete(
            "Artifact expansion stopped after the configured derived-object budget",
        )?;
        Ok(false)
    }

    fn add_signature_observations(
        &mut self,
        input_node: u64,
        bytes: &[u8],
    ) -> Result<(), Box<dyn Error>> {
        let available = self.max_objects.saturating_sub(self.created_objects);
        let report = file_signatures::add_limited(self.case, input_node, bytes, available)?;
        self.created_objects = self
            .created_objects
            .checked_add(report.retained)
            .ok_or("artifact object count overflow")?;
        if report.omitted != 0 {
            self.complete = false;
            self.case.mark_incomplete(
                "One or more artifact signature observations were omitted after the configured derived-object budget",
            )?;
        }
        Ok(())
    }

    fn charge_input_bytes(&self, bytes: &[u8]) -> Result<ChargedInput, ExpansionError> {
        ChargedInput::from_slice(self.memory, bytes)
    }
}

pub(in crate::workbench) use l2_core::hex::encode_hex;

#[cfg(test)]
#[path = "../../../tests/unit_extracted/workbench_expand_engine.rs"]
mod regression_tests;
