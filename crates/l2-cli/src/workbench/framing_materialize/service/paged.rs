//! Disk-backed, fixed-stride frame evidence for automatic recovery

use super::{
    FRAME_SCHEMA_VERSION, FRAMING_LIMITATION, FramingOutcome, FramingReceipt,
    FramingSelectionBasis, MaterializedFrames, Selection, add_edge, clip_mappings, link_receipt,
    materialize, store_receipt,
};
use l2_workbench::{
    carrier::discovery::mapped_node_with_supporting_mappings,
    evidence::{ByteMapping, Case, CheckedByteMappingCursor, MAX_NODES},
    protocol::{BoundaryStatus, FrameBoundary, FramingKind, frame_boundaries},
};
use serde_json::{Value, json};
use std::{
    error::Error,
    fs::File,
    io::{Read, Seek, Write},
};

// Keep scratch storage independent of the number of framing hypotheses
pub(in crate::workbench) const PAGE_BYTES: usize = 4096;

fn individual_capacity(case: &Case, pages: usize) -> usize {
    // Three edges materialize each frame. Record discovery later requires two
    // more per origin, including frames admitted by earlier partitions. The
    // source-range count conservatively bounds the number of mapped origins
    let pending = case.resource_usage().source_ranges.saturating_mul(2);
    let edge_slots = case
        .relationship_limit()
        .saturating_sub(case.relationship_usage())
        .saturating_sub(pending)
        .saturating_sub(5 + pages);
    let node_slots = MAX_NODES.saturating_sub(case.nodes().len() + 1 + pages);
    node_slots.min(edge_slots / 5)
}

impl super::PreparedFraming {
    // Share a constrained graph across all surviving widths. Small partitions
    // spend only their actual count, leaving unused slots for larger siblings
    pub(in crate::workbench) fn cohort_limit(
        case: &Case,
        lengths: &(impl Iterator<Item = usize> + Clone),
        rules: &[FramingKind],
        cohorts: usize,
        proposals_per_frame: usize,
    ) -> Option<usize> {
        // Discovery reports are scheduled before their child work. Every
        // report sees the same free space until those children start running
        let capacity = individual_capacity(case, 0) / cohorts.max(1);
        let demand = |limit: usize| {
            lengths
                .clone()
                .flat_map(|length| {
                    rules.iter().filter_map(move |rule| {
                        match *rule {
                            // A one-byte partition can have at most 256 distinct contents
                            FramingKind::FixedSize { bytes: 1 } => Some(length.min(256).min(limit)),
                            FramingKind::FixedSize {
                                bytes: width @ 2..=PAGE_BYTES,
                            } => Some((length / width).min(limit)),
                            _ => None,
                        }
                    })
                })
                .fold(0_usize, usize::saturating_add)
        };
        // Short runs often have few applicable transforms. Preserve their
        // complete learning samples when each competing cohort fits in half
        // its graph share, leaving the other half for follow-up evidence
        let requested = demand(usize::MAX);
        if requested <= capacity
            && (proposals_per_frame == 0
                || ((cohorts <= 1 || requested <= capacity / 2)
                    && lengths.clone().all(|length| length <= PAGE_BYTES)))
        {
            return None;
        }
        // All eager children drain before the first indexed page. Even when
        // links spill, a frame plus its proposal report and each transform's
        // receipt plus output consume *nodes*. Leave half the available slots
        // for regional, recursive and record evidence
        let candidates = proposals_per_frame.saturating_add(1);
        let mut budget = capacity / 2 / candidates;
        if proposals_per_frame != 0 {
            let nodes = MAX_NODES.saturating_sub(case.nodes().len()) / cohorts.max(1);
            budget = budget.min(nodes / 2 / candidates / 2);
        }
        if requested <= budget {
            return None;
        }
        let (mut low, mut high) = (0, budget);
        while low < high {
            let middle = low + (high - low).div_ceil(2);
            if demand(middle) <= budget {
                low = middle;
            } else {
                high = middle - 1;
            }
        }
        Some(low)
    }
}

pub(super) struct Pages {
    file: Option<File>,
    input_blob: String,
    input_kind: String,
    mappings: Vec<ByteMapping>,
    length: usize,
    width: usize,
    page_bytes: usize,
    individual: usize,
}

// Infer a stride only from complete frames of this input. The selected rule
// remains authoritative, including how it classifies the final suffix
pub(in crate::workbench) fn indexed_width(bytes: &[u8], rule: &FramingKind) -> Option<usize> {
    let width = match *rule {
        FramingKind::FixedSize { bytes: width } => width,
        FramingKind::Delimiter { .. } | FramingKind::LengthPrefix { .. } => {
            let mut boundaries = frame_boundaries(bytes, rule);
            let FrameBoundary::Frame(first) = boundaries.next()? else {
                return None;
            };
            let width = first.end;
            if width > PAGE_BYTES
                || !boundaries.all(|boundary| match boundary {
                    FrameBoundary::Frame(range) => range.end - range.start == width,
                    FrameBoundary::Tail { range, status } => {
                        status == BoundaryStatus::IncompleteTail
                            && range.end - range.start < width
                            && tail_agrees(bytes, range.start, rule)
                    }
                })
            {
                return None;
            }
            width
        }
    };
    (1..=PAGE_BYTES).contains(&width).then_some(width)
}

// A short final frame might advertise a different length. Compare even a
// partially visible field to the first frame, without assuming uncaptured bytes
fn tail_agrees(bytes: &[u8], tail: usize, rule: &FramingKind) -> bool {
    let FramingKind::LengthPrefix { offset, width, .. } = *rule else {
        return true;
    };
    let Some(start) = tail.checked_add(offset).filter(|&n| n < bytes.len()) else {
        return true;
    };
    let seen = width.min(bytes.len() - start);
    bytes.get(start..start + seen) == bytes.get(offset..offset + seen)
}

fn materialization_share(case: &Case, report_node: Option<u64>, rule: &FramingKind) -> usize {
    let share = report_node
        .and_then(|id| case.node(id))
        .and_then(|report| report.details.get("fixed_frame_share"))
        .and_then(Value::as_u64)
        .and_then(|count| usize::try_from(count).ok())
        .unwrap_or(usize::MAX);
    // Only fixed-size rules participated in the original cohort estimate
    // Page other dense, proven strides before allocating individual nodes
    if matches!(rule, FramingKind::FixedSize { .. }) {
        share
    } else {
        share.min(crate::workbench::records::service::RecordRun::INLINE_FRAMES)
    }
}

// Only TCP runs carry byte mappings. A decoded stream is addressed relative
// to its own retained blob, after checking both sides of the decoder receipt
fn input_mappings(case: &Case, input: u64) -> Result<Vec<ByteMapping>, Box<dyn Error>> {
    let node = case.node(input).ok_or("missing framing input")?;
    if node.kind == "decoding_output" {
        super::contextual_bytes(case, node)?;
        return Ok(Vec::new());
    }
    if node.kind != "tcp_byte_run" {
        return Err("invalid indexed framing input".into());
    }
    let mapped = mapped_node_with_supporting_mappings(case, input)?;
    let mut mappings = Vec::new();
    mappings.try_reserve_exact(mapped.mappings.len())?;
    mappings.extend(mapped.mappings.into_iter().map(ByteMapping::from));
    Ok(mappings)
}

pub(super) fn prepare(
    case: &Case,
    input_node: u64,
    rule: &FramingKind,
    report_node: Option<u64>,
    directory: &std::path::Path,
) -> Result<Option<Pages>, Box<dyn Error>> {
    let Some(node) = case
        .node(input_node)
        .filter(|node| matches!(node.kind.as_str(), "tcp_byte_run" | "decoding_output"))
    else {
        return Ok(None);
    };
    let input_blob = node.blob.as_ref().ok_or("missing framing input blob")?;
    let bytes = &case
        .blob(input_blob)
        .ok_or("missing framing input bytes")?
        .bytes;
    let Some(width) = indexed_width(bytes, rule) else {
        return Ok(None);
    };
    let count = bytes.len() / width;
    let page_bytes = PAGE_BYTES / width * width;
    let share = materialization_share(case, report_node, rule);
    // Repeated single bytes need at most one content task per byte value.
    // Wider frames keep their normal downstream jobs whenever the graph fits
    if (width == 1 && count <= 256.min(share))
        || (width != 1 && count <= share.min(individual_capacity(case, 0)))
    {
        return Ok(None);
    }
    let mappings = input_mappings(case, input_node)?;
    // A transformed stream has no mapped representative. Scan all byte
    // ordinals directly instead of handing untracked aliases to discovery
    let individual = if width == 1 && node.kind == "decoding_output" {
        0
    } else if width == 1 {
        let mut seen = [false; 256];
        for &value in bytes {
            *seen
                .get_mut(usize::from(value))
                .ok_or("invalid byte index")? = true;
        }
        let distinct = seen.into_iter().filter(|seen| *seen).count();
        // Retain all distinct representatives or scan every indexed byte.
        // A partial representative set cannot certify the other values
        if distinct <= share { distinct } else { 0 }
    } else {
        let pages = (count * width).div_ceil(page_bytes);
        let available = individual_capacity(case, pages).min(share);
        // The eager working set may be full while a paged graph can still
        // retain a record seed, its framing receipt and the page index
        let fits_first = case.node_limit().saturating_sub(case.nodes().len()) >= pages + 2
            && case
                .relationship_limit()
                .saturating_sub(case.relationship_usage())
                >= pages + 8;
        (page_bytes / width)
            .min(count)
            .min(available.max(usize::from(fits_first)))
    };
    // A directly requested single page with no room for even one frame must
    // surface the normal atomic quota error instead of an index-only success
    if report_node.is_none() && count > 0 && bytes.len() <= page_bytes && individual == 0 {
        return Ok(None);
    }
    // One page already fits the commit buffer. Short decoded inputs can
    // therefore use their immutable Case bytes without a per-run scratch file
    let file = if bytes.len() <= PAGE_BYTES {
        None
    } else {
        let mut file = tempfile::tempfile_in(directory)?;
        file.write_all(bytes)?;
        file.rewind()?;
        Some(file)
    };
    Ok(Some(Pages {
        file,
        mappings,
        input_blob: input_blob.clone(),
        length: bytes.len(),
        input_kind: node.kind.clone(),
        width,
        page_bytes,
        individual,
    }))
}

impl Pages {
    pub(super) const fn len(&self) -> usize {
        self.length
    }

    const fn complete_bytes(&self) -> usize {
        self.length - self.length % self.width
    }

    const fn page_count(&self) -> usize {
        self.complete_bytes().div_ceil(self.page_bytes)
    }

    const fn uses_representatives(&self) -> bool {
        self.width == 1 && self.individual != 0
    }

    pub(super) fn required_nodes(&self) -> usize {
        1 + self.page_count() + self.individual + usize::from(self.complete_bytes() < self.length)
    }

    pub(super) const fn deferred_partition(&self) -> Option<(usize, usize)> {
        let frames = self.length / self.width;
        if self.uses_representatives() || self.individual == frames {
            None
        } else {
            Some((self.width, frames - self.individual))
        }
    }

    pub(super) fn describe(&self, details: &mut Value) -> Result<&'static str, Box<dyn Error>> {
        let fields = details.as_object_mut().ok_or("invalid framing details")?;
        fields.insert("page_count".into(), json!(self.page_count()));
        fields.insert("frame_width".into(), json!(self.width));
        let count_field = if self.uses_representatives() {
            "distinct_contents"
        } else {
            "individually_materialized"
        };
        fields.insert(count_field.into(), json!(self.individual));
        if self.width == 1 {
            fields.insert(
                "record_eligibility".into(),
                json!("no_disjoint_identifier_and_sequence"),
            );
            Ok("paged_framing_receipt")
        } else {
            Ok("custom_protocol_framing_receipt")
        }
    }

    pub(super) fn commit(
        mut self,
        case: &mut Case,
        input_node: u64,
        rule: &FramingKind,
        basis: FramingSelectionBasis,
    ) -> Result<FramingOutcome, Box<dyn Error>> {
        let source = case.node(input_node).ok_or("missing framed input")?;
        if source.kind != self.input_kind || source.blob.as_ref() != Some(&self.input_blob) {
            return Err("framing source changed before commit".into());
        }
        if self.input_kind == "decoding_output" {
            super::contextual_bytes(case, source)?;
        }
        // Only complete intervals enter the fixed-width index. The remaining
        // bytes retain the ordinary tail status, offsets and source mappings
        let end = self.complete_bytes();
        let trailing = (end < self.length).then_some(super::ByteRange {
            start: end,
            end: self.length,
        });
        let status = if trailing.is_some() {
            BoundaryStatus::IncompleteTail
        } else {
            BoundaryStatus::Complete
        };
        let receipt = store_receipt(
            case,
            &FramingReceipt {
                content_screen: None,
                schema_version: FRAME_SCHEMA_VERSION,
                input_node,
                input_kind: &self.input_kind,
                input_blob: &self.input_blob,
                input_length: self.length,
                input_sha256: self
                    .input_blob
                    .strip_prefix("sha256:")
                    .ok_or("invalid input digest")?,
                framing_rule: rule,
                selection_basis: basis,
                status,
                frame_count: self.length / self.width,
                trailing,
                issue_offset: trailing.map(|range| range.start),
            },
            Some(&self),
        )?;
        let mut frames = self.materialize_prefix(case, input_node, receipt, rule)?;
        if let Some(range) = trailing {
            let mut cursor = CheckedByteMappingCursor::new(&self.mappings)?;
            let mappings = clip_mappings(&self.mappings, &mut cursor, range.start..range.end)?;
            let mut bytes = vec![0; range.end - range.start];
            self.read_checked(case, range.start, &mut bytes)?;
            frames.tail_node = Some(super::store_segment(
                case,
                input_node,
                range,
                super::SegmentKind::Tail { status },
                &bytes,
                &mappings,
            )?);
            frames.trailing = trailing;
            frames.status = status;
        }
        link_receipt(case, input_node, receipt, basis, &frames)?;
        case.add_limitation(FRAMING_LIMITATION)?;
        Ok(FramingOutcome {
            receipt_node: receipt,
            frame_nodes: frames.nodes,
            tail_node: frames.tail_node,
            status,
        })
    }

    fn materialize_prefix(
        &mut self,
        case: &mut Case,
        input_node: u64,
        receipt: u64,
        rule: &FramingKind,
    ) -> Result<MaterializedFrames, Box<dyn Error>> {
        let mut buffer = [0; PAGE_BYTES];
        let mut first = [None; 256];
        let mut frames = MaterializedFrames {
            nodes: Vec::new(),
            status: BoundaryStatus::Complete,
            trailing: None,
            tail_node: None,
        };
        let end = self.complete_bytes();
        for start in (0..end).step_by(self.page_bytes) {
            let size = self.page_bytes.min(end - start);
            let page = buffer.get_mut(..size).ok_or("invalid framing page")?;
            self.read_checked(case, start, page)?;
            self.index_page(case, input_node, receipt, start, page, rule)?;
            if self.uses_representatives() {
                for (index, &value) in page.iter().enumerate() {
                    let slot = first
                        .get_mut(usize::from(value))
                        .ok_or("invalid byte index")?;
                    slot.get_or_insert((start + index, value));
                }
            } else if start == 0 && self.individual != 0 {
                let prefix = page
                    .get(..self.individual * self.width)
                    .ok_or("invalid analysis prefix")?;
                let selection = Selection {
                    content_screen: None,
                    input_kind: self.input_kind.clone(),
                    input_blob: self.input_blob.clone(),
                    input_bytes: prefix.to_vec(),
                    mappings: std::mem::take(&mut self.mappings),
                };
                frames = materialize(case, input_node, &selection, rule)?;
                self.mappings = selection.mappings;
            }
        }
        if self.uses_representatives() {
            frames.nodes = self.representatives(case, input_node, &first)?;
        }
        Ok(frames)
    }

    fn read_checked(
        &mut self,
        case: &Case,
        start: usize,
        bytes: &mut [u8],
    ) -> Result<(), Box<dyn Error>> {
        let end = start
            .checked_add(bytes.len())
            .ok_or("framing page end overflow")?;
        let source = case
            .blob(&self.input_blob)
            .and_then(|blob| blob.bytes.get(start..end))
            .ok_or("framing page extends beyond its source")?;
        if let Some(file) = self.file.as_mut() {
            file.read_exact(bytes)?;
            if bytes != source {
                return Err("framing page differs from its source".into());
            }
        } else {
            bytes.copy_from_slice(source);
        }
        Ok(())
    }

    fn index_page(
        &self,
        case: &mut Case,
        input_node: u64,
        receipt: u64,
        start: usize,
        page: &[u8],
        rule: &FramingKind,
    ) -> Result<(), Box<dyn Error>> {
        let end = start + page.len();
        let mut details = json!({
            "version":1, "input_node":input_node, "first_frame":start/self.width,
            "frame_count":page.len()/self.width, "stream_start":start, "stream_end":end,
            "sha256":l2_workbench::sha256(page),
        });
        // Page geometry alone cannot distinguish two different rules that
        // happened to produce the same complete intervals on this input
        let fields = details.as_object_mut().ok_or("invalid page details")?;
        match rule {
            FramingKind::Delimiter { byte } => {
                fields.insert("delimiter_byte".into(), json!(byte));
            }
            FramingKind::LengthPrefix { .. } => {
                fields.insert("length_prefix".into(), json!(rule));
            }
            FramingKind::FixedSize { .. } => {}
        }
        let node = case.add_node("framing_evidence_page", None, Vec::new(), details)?;
        add_edge(
            case,
            receipt,
            node,
            "indexed_frames",
            "The input range contains consecutive complete frames of the selected fixed width",
        )?;
        Ok(())
    }

    // A single byte cannot encode disjoint identifier and sequence fields.
    // Analyze each distinct content once, preserving the first observed mapping
    fn representatives(
        &self,
        case: &mut Case,
        input_node: u64,
        first: &[Option<(usize, u8)>; 256],
    ) -> Result<Vec<u64>, Box<dyn Error>> {
        let mut offsets: Vec<_> = first.iter().flatten().copied().collect();
        offsets.sort_unstable();
        let mut cursor = CheckedByteMappingCursor::new(&self.mappings)?;
        let mut nodes = Vec::new();
        nodes.try_reserve_exact(self.individual)?;
        for (offset, value) in offsets {
            let mappings = clip_mappings(&self.mappings, &mut cursor, offset..offset + 1)?;
            let details = json!({
                "input_node": input_node,
                "stream_start": offset,
                "stream_end": offset + 1,
                "frame_index": offset,
            });
            nodes.push(case.add_mapped_bytes_node(
                "paged_frame_content",
                &[value],
                &mappings,
                details,
            )?);
        }
        Ok(nodes)
    }
}

#[cfg(test)]
#[path = "../../../../tests/workbench/framing_materialize/paged.rs"]
mod tests;

// Materialize only frames that require ordinary child tasks. The receipt already
// records every ordinal, including negative decisions and repeated byte strings
pub(in crate::workbench) fn retain_selected(
    case: &mut Case,
    input: u64,
    receipt: u64,
    width: usize,
    ordinals: &[usize],
) -> Result<Vec<u64>, Box<dyn Error>> {
    if ordinals.is_empty() {
        return Ok(Vec::new());
    }
    let mappings = input_mappings(case, input)?;
    let mut cursor = CheckedByteMappingCursor::new(&mappings)?;
    let mut frames = Vec::new();
    frames.try_reserve_exact(ordinals.len())?;
    let blob = case
        .node(input)
        .and_then(|n| n.blob.clone())
        .ok_or("missing input")?;
    for &frame_index in ordinals {
        let start = frame_index
            .checked_mul(width)
            .ok_or("frame offset overflow")?;
        let end = start.checked_add(width).ok_or("frame end overflow")?;
        let bytes = case
            .blob(&blob)
            .and_then(|b| b.bytes.get(start..end))
            .ok_or("invalid frame range")?
            .to_vec();
        let clipped = clip_mappings(&mappings, &mut cursor, start..end)?;
        let frame = super::store_segment(
            case,
            input,
            super::ByteRange { start, end },
            super::SegmentKind::Frame {
                frame_index,
                disposition: None,
            },
            &bytes,
            &clipped,
        )?;
        super::link_frame(case, receipt, frame, false)?;
        frames.push(frame);
    }
    Ok(frames)
}
