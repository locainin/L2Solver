//! Reconcile normalized framing evidence with its receipt and manifest counters

mod decoded;
mod index;
mod partition;
mod records;
mod screened;
mod tar;

use crate::recovery_ledger::{ByteNegatives, RecordApplications};
use index::Index;

#[cfg(test)]
#[path = "../../../../tests/result_directory/manifest/verify/frames.rs"]
mod tests;

use super::invalid_result;
use crate::{export::BlockedFrame, result_directory::bounded, workbench::RecordRun};
use l2_workbench::evidence::{Case, Edge, EvidenceStatus, Node};
use partition::{Page, Partition, Segment};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, io};

fn invalid(reason: &str) -> io::Error {
    invalid_result(&format!("inconsistent frame coverage: {reason}"))
}

fn details<'a, T: Deserialize<'a>>(node: &'a Node) -> io::Result<T> {
    T::deserialize(&node.details)
        .map_err(|_| invalid(&format!("malformed {} node {}", node.kind, node.id)))
}

#[derive(Default)]
pub(super) struct Totals {
    grouped: u64,
    deferred: u64,
    inconclusive: u64,
    maximum: u64,
    pub(super) estimated: bool,
}

impl Totals {
    pub(super) fn merge(&mut self, case: &Self) -> io::Result<()> {
        let add = |a: u64, b| a.checked_add(b).ok_or_else(|| invalid("total overflow"));
        self.grouped = add(self.grouped, case.grouped)?;
        self.deferred = add(self.deferred, case.deferred)?;
        self.inconclusive = add(self.inconclusive, case.inconclusive)?;
        self.maximum = add(self.maximum, case.maximum)?;
        self.estimated |= case.estimated;
        Ok(())
    }

    pub(super) fn check_grouped(&self, expected: u64, stage: u32) -> io::Result<()> {
        // Stage 47 already authenticated the individual ordered origins
        if (stage != 47 || expected != 0) && self.grouped != expected {
            return Err(invalid("grouped frame negatives disagree with Case ledger"));
        }
        Ok(())
    }

    pub(super) fn check(
        &self,
        (deferred, inconclusive): (u64, u64),
        omitted_cases: u64,
    ) -> io::Result<()> {
        // A whole omitted Case has no graph against which to reconcile its contribution
        if self.deferred > deferred
            || self.inconclusive > inconclusive
            || (omitted_cases == 0
                && (deferred > self.maximum || self.inconclusive != inconclusive))
        {
            return Err(invalid("manifest counts differ from retained intervals"));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
pub(super) struct Scope {
    #[serde(deserialize_with = "bounded::deserialize_source_id")]
    pub(super) source_id: String,
    #[serde(
        default,
        deserialize_with = "bounded::deserialize_optional_limited_string::<_, 16>"
    )]
    pub(super) kind: Option<String>,
    #[serde(
        default,
        deserialize_with = "bounded::deserialize_optional_limited_string::<_, 4194304>"
    )]
    pub(super) task_dispositions: Option<String>,
    pub(super) recovery_ledger: Option<crate::export::RecoveryCoverage>,
    #[serde(default, deserialize_with = "blocked_intervals")]
    pub(super) blocked_frames: Option<Vec<BlockedFrame>>,
}

fn blocked_intervals<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Vec<BlockedFrame>>, D::Error> {
    bounded::deserialize_limited_seq::<_, BlockedFrame, { Case::MAX_PAGED_NODES }>(d).map(Some)
}

#[derive(Deserialize, Serialize)]
struct Projection {
    origins: [Option<u64>; 2],
    frame_count: usize,
    selected: usize,
    pages: usize,
}

impl Projection {
    fn observe_origin(&mut self, edge: &Edge) -> io::Result<()> {
        let target = self
            .origins
            .iter_mut()
            .find(|id| **id == Some(edge.to))
            .filter(|_| edge.status == EvidenceStatus::Observed)
            .ok_or_else(|| invalid("incorrect record selection origin"))?;
        *target = None;
        Ok(())
    }
}

#[derive(Deserialize)]
struct ParseMetadata {
    input_node: Option<u64>,
    input_count: u64,
    record_count: u64,
    rejected_input_count: Option<u64>,
    paged_input: Option<records::Coverage>,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Serialize)]
enum Attachment {
    Analysis,
    Gap,
    Transform,
}

// Retain only framing projections until the edge section resolves their owners
// Each Case has independent node IDs. Nothing here scales with raw occurrence counts
#[derive(Default)]
pub(super) struct Ledger {
    runs: Index<(usize, String)>,
    decoded: decoded::Decoded,
    tar: tar::Archives,
    partitions: Index<Partition>,
    ordinary_inputs: Index<u64>,
    byte_checks: Index<(ByteNegatives, ByteNegatives)>,
    screens: Index<screened::Screen>,
    pages: Index<Page>,
    segments: Index<Segment>,
    pending: Index<(u64, Attachment)>,
    blocked: HashMap<u64, BlockedFrame>,
    // Each compact record run needs exactly two links, irrespective of its length
    record_links: Index<Projection>,
    record_frames: Index<()>,
    assemblies: Index<records::Assembly>,
    applications: RecordApplications,
    legacy_parse: bool,
    legacy: bool,
}

impl Ledger {
    pub(super) fn begin(&mut self, blocked: Option<Vec<BlockedFrame>>) -> io::Result<()> {
        let Some(blocked) = blocked else {
            self.legacy = true;
            return Ok(());
        };
        for entry in blocked {
            if self.blocked.insert(entry.receipt_node, entry).is_some() {
                return Err(invalid("duplicate blocked interval"));
            }
        }
        Ok(())
    }

    pub(super) fn node(&mut self, node: &Node, length: Option<usize>) -> io::Result<()> {
        let value = &node.details;
        match node.kind.as_str() {
            "tar_framing_receipt" => self.tar_receipt(node, length)?,
            "tar_member" => self.tar.member(node, length)?,
            RecordRun::KIND => self.record_run(node)?,
            "record_parse_receipt" => self.parsed_run(node)?,
            "record_application_frame" if length.is_some() => {
                self.record_frames.insert(node.id, ())?;
            }

            "recovery_framing_discovery_report" if value.get("single_byte_negatives").is_some() => {
                let expected: ByteNegatives = serde_json::from_value(
                    value
                        .get("single_byte_negatives")
                        .ok_or_else(|| invalid("missing byte pass"))?
                        .clone(),
                )
                .map_err(|_| invalid("malformed byte pass"))?;
                if expected.runs == 0
                    || Some(expected.runs)
                        != value
                            .get("input_run_count")
                            .and_then(serde_json::Value::as_u64)
                    || !node.ranges.is_empty()
                    || length.is_none_or(|n| n == 0)
                {
                    return Err(invalid("byte pass does not match its discovery cohort"));
                }
                let actual = ByteNegatives::start(expected.pair_frames.is_some());
                self.byte_checks.insert(node.id, (expected, actual))?;
            }
            "decoding_receipt" => self.decoded.receipt(node, length)?,
            "tcp_byte_run" | "decoding_output" => self.byte_stream(node, length)?,
            "custom_protocol_framing_receipt"
                if value.get("page_count").is_none()
                    && value.get("individually_materialized").is_none()
                    && value.get("frame_width").is_none() =>
            {
                let input = value
                    .get("input_node")
                    .and_then(serde_json::Value::as_u64)
                    .ok_or_else(|| invalid("missing framing input"))?;
                if value.get("content_screen").is_some() {
                    self.decoded.require(input)?;
                    self.screens
                        .insert(node.id, screened::Screen::new(node, &self.runs)?)?;
                } else {
                    self.ordinary_inputs.insert(node.id, input)?;
                }
            }
            "custom_protocol_framing_receipt" | "paged_framing_receipt" => {
                let partition = Partition::new(
                    node,
                    &self.runs,
                    self.blocked.remove(&node.id),
                    &mut self.decoded,
                )?;
                self.partitions.insert(node.id, partition)?;
            }
            "framing_evidence_page" => {
                if !node.ranges.is_empty() {
                    return Err(invalid("page index has packet mappings"));
                }
                self.pages.insert(node.id, details(node)?)?;
            }
            "custom_protocol_frame" | "custom_protocol_framing_tail" | "paged_frame_content" => {
                if node.kind == "custom_protocol_frame" {
                    self.record_frames.insert(node.id, ())?;
                }
                let segment = Segment::new(node, length)?;
                self.decoded.check_ranges(node, segment.input_node)?;
                self.segments.insert(node.id, segment)?;
            }
            "framing_search_gaps" => self.attach(node, length, Attachment::Gap)?,
            "framing_analysis" => self.attach(node, length, Attachment::Analysis)?,
            "framing_transform_page" => self.attach(node, length, Attachment::Transform)?,
            _ => {}
        }
        Ok(())
    }

    fn attach(&mut self, node: &Node, length: Option<usize>, kind: Attachment) -> io::Result<()> {
        let receipt = node
            .details
            .get("receipt_node")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| invalid("missing receipt"))?;
        if !node.ranges.is_empty()
            || (kind != Attachment::Transform && (node.blob.is_some() || length.is_some()))
        {
            return Err(invalid("unexpected framing coverage bytes or ranges"));
        }
        if !self.partitions.update(receipt, |part| match kind {
            Attachment::Analysis => part.analysis(node),
            Attachment::Gap => part.gap(node),
            Attachment::Transform => part.transform(node, length),
        })? {
            return Err(invalid("unknown receipt"));
        }
        self.pending.insert(node.id, (receipt, kind))
    }

    fn byte_stream(&mut self, node: &Node, length: Option<usize>) -> io::Result<()> {
        let digest = node
            .blob
            .as_deref()
            .and_then(|id| id.strip_prefix("sha256:"));
        let (Some(length), Some(digest)) = (length, digest) else {
            return Ok(());
        };
        if node.kind == "tcp_byte_run"
            || (length > 0
                && self
                    .decoded
                    .output(node, digest, &self.runs, &self.record_frames)?)
        {
            self.runs.insert(node.id, (length, digest.to_owned()))?;
        }
        Ok(())
    }

    fn record_run(&mut self, node: &Node) -> io::Result<()> {
        let run: RecordRun = details(node)?;
        self.decoded.check_ranges(node, run.input_node)?;
        let digest = node
            .blob
            .as_deref()
            .and_then(|id| id.strip_prefix("sha256:"));
        if !run.valid_selection()
            || !self
                .partitions
                .matches(run.receipt_node, |p| p.matches_run(&run))?
            || !self.runs.matches(run.input_node, |(_, source)| {
                Some(source.as_str()) == digest
            })?
        {
            return Err(invalid("record selection differs from its framing receipt"));
        }
        self.record_links.insert(
            node.id,
            Projection {
                origins: [Some(run.input_node), Some(run.receipt_node)],
                frame_count: run.frame_count,
                selected: run.selected,
                pages: run
                    .page_count()
                    .ok_or_else(|| invalid("invalid record page width"))?,
            },
        )
    }

    fn parsed_run(&mut self, node: &Node) -> io::Result<()> {
        let ParseMetadata {
            input_node,
            input_count,
            record_count,
            rejected_input_count,
            paged_input,
        } = details(node)?;
        self.legacy_parse |= rejected_input_count.is_none();
        let rejected = rejected_input_count.unwrap_or_default();
        // Multiple records per selected frame are permitted. A rejected frame
        // cannot supply a record, including at the end of a partially used page
        if rejected > input_count || (rejected == input_count && record_count != 0) {
            return Err(invalid("impossible rejected input count"));
        }
        let mut pages = 0;
        if let Some(coverage) = paged_input {
            let (count, assembly) = coverage.validate(
                input_node,
                input_count,
                rejected_input_count,
                &self.record_links,
            )?;
            pages = count;
            self.assemblies.insert(node.id, assembly)?;
        }
        self.applications
            .merge(RecordApplications {
                assemblies: 1,
                selected_inputs: input_count,
                parsed_records: record_count,
                rejected_inputs: rejected,
                pages,
            })
            .map_err(|_| invalid("record application count overflow"))
    }

    pub(super) fn check_records(&self, expected: Option<RecordApplications>) -> io::Result<()> {
        // Version 8 packages predating paged assembly lack the new counters
        let agrees = expected.map_or(self.applications.pages == 0, |counts| {
            !self.legacy_parse && counts == self.applications
        });
        if !agrees {
            return Err(invalid(
                "record application totals differ from retained receipts",
            ));
        }
        Ok(())
    }

    pub(super) fn edge(&mut self, edge: &Edge) -> io::Result<()> {
        let observed = edge.status == EvidenceStatus::Observed;
        match edge.relation.as_str() {
            "recovery_result" if !self.byte_checks.is_empty() => {
                self.byte_checks.update(edge.from, |(_, actual)| {
                    if edge.status != EvidenceStatus::Hypothesis
                        || edge.to >= edge.from
                        || !self.decoded.require(edge.to)?
                        || !self.runs.matches(edge.to, |(length, digest)| {
                            actual.push(edge.to, *length, digest)
                        })?
                    {
                        return Err(invalid("invalid decoder in fixed-size pass"));
                    }
                    Ok(())
                })?;
            }
            "record_parse_rejected" => {
                self.assemblies
                    .update(edge.to, |links| links.reject(edge))?;
            }
            "record_assembly" => {
                self.assemblies.update(edge.from, |links| {
                    links.observe(edge, &self.record_links, &self.record_frames)
                })?;
            }
            "produced" => self.decoded.produced(edge)?,
            "derived_from" => {
                self.tar.derived(edge)?;
                self.decoded.derived(edge)?;
                self.record_links
                    .update(edge.from, |links| links.observe_origin(edge))?;
            }
            "framing_rule_selected_from" => {
                self.screens
                    .update(edge.to, |screen| screen.link(edge.from, true, observed))?;
            }
            "framing_tested_by" => {
                self.screens
                    .update(edge.to, |screen| screen.link(edge.from, false, observed))?;
                self.partitions.update(edge.to, |part| {
                    if !observed || part.linked || part.input != edge.from {
                        return Err(invalid("incorrect input link"));
                    }
                    part.linked = true;
                    Ok(())
                })?;
            }
            "indexed_frames" => {
                let page = self
                    .pages
                    .remove(edge.to)?
                    .ok_or_else(|| invalid("missing or repeated page"))?;
                if !observed || !self.partitions.update(edge.from, |p| p.page(&page))? {
                    return Err(invalid("incorrect page owner"));
                }
            }
            "materialized" => self.materialized(edge)?,
            "analyzed_frames" => self.link(edge, Attachment::Analysis)?,
            "unfinished_transforms" => self.link(edge, Attachment::Gap)?,
            "checked_transforms" => self.link(edge, Attachment::Transform)?,
            _ => {}
        }
        Ok(())
    }

    fn link(&mut self, edge: &Edge, kind: Attachment) -> io::Result<()> {
        let status = if kind == Attachment::Gap {
            EvidenceStatus::Unresolved
        } else {
            EvidenceStatus::Observed
        };
        if edge.status != status || self.pending.remove(edge.from)? != Some((edge.to, kind)) {
            return Err(invalid("incorrect framing coverage link"));
        }
        Ok(())
    }

    fn materialized(&mut self, edge: &Edge) -> io::Result<()> {
        let segment = self
            .segments
            .remove(edge.to)?
            .filter(|_| edge.status == EvidenceStatus::Observed)
            .ok_or_else(|| invalid("missing or repeated segment"))?;
        if self
            .screens
            .update(edge.from, |screen| screen.materialize(&segment))?
        {
            return Ok(());
        }
        if segment.content_negative.is_some() {
            return Err(invalid("screened segment without its content summary"));
        }
        let input = segment.input_node;
        if !self
            .partitions
            .update(edge.from, |p| p.materialize(segment))?
            && !self.ordinary_inputs.matches(edge.from, |&id| id == input)?
        {
            return Err(invalid("incorrect owner of materialized frame"));
        }
        Ok(())
    }

    pub(super) fn finish(self, totals: &mut Totals) -> io::Result<()> {
        self.byte_checks.finish(|(expected, actual)| {
            if actual != expected {
                return Err(invalid("fixed-size pass differs from decoder origins"));
            }
            totals.grouped = actual.add_to(totals.grouped)?;
            Ok(())
        })?;
        self.tar.finish()?;
        self.decoded.finish()?;
        self.screens.finish(|screen| screen.finish(totals))?;
        self.assemblies.finish(records::Assembly::finish)?;
        self.record_links.finish(|links| {
            if links.origins.iter().any(Option::is_some) {
                return Err(invalid("unlinked record run"));
            }
            Ok(())
        })?;
        if !self.pending.is_empty()
            || !self.pages.is_empty()
            || !self.blocked.is_empty()
            || !self.segments.is_empty()
        {
            return Err(invalid(
                "unlinked page, segment, analysis, transform, gap or blocked interval",
            ));
        }
        self.partitions
            .finish(|part| part.finish(totals, self.legacy))
    }
}
