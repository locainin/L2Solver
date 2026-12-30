//! Reconcile the automatic content check against every variable-width frame

use super::{Index, Node, Segment, Totals, details, invalid, io};
use l2_workbench::protocol::FramingKind;
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
struct Receipt<'a> {
    input_node: u64,
    input_length: usize,
    input_sha256: &'a str,
    frame_count: usize,
    framing_rule: FramingKind,
    selection_basis: Basis,
    content_screen: Summary,
    status: &'a str,
    trailing: Option<Tail>,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Basis {
    Discovered { report_node: u64 },
}

#[derive(Deserialize)]
struct Tail {
    start: usize,
    end: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Summary {
    version: u8,
    content_negative: usize,
    #[serde(default)]
    inconclusive: usize,
    forwarded: usize,
    work_bytes: usize,
}

// The receipt is immutable. Decrement the expected dispositions only when
// the materialization link resolves the exact next ordinal and byte interval
#[derive(Serialize, Deserialize)]
pub(super) struct Screen {
    input: u64,
    report: u64,
    next: usize,
    start: usize,
    end: usize,
    length: usize,
    negatives: usize,
    inconclusive: usize,
    observed_limits: usize,
    forwarded: usize,
    linked: bool,
    selected: bool,
}

impl Screen {
    pub(super) fn new(node: &Node, runs: &Index<(usize, String)>) -> io::Result<Self> {
        let receipt: Receipt<'_> = details(node)?;
        let summary = receipt.content_screen;
        let length = receipt.input_length;
        let Basis::Discovered { report_node } = receipt.selection_basis;
        if summary.version != 1
            || summary
                .content_negative
                .checked_add(summary.forwarded)
                .and_then(|n| n.checked_add(summary.inconclusive))
                != Some(receipt.frame_count)
            || summary.work_bytes < length
            || length == 0
            || receipt.frame_count > length
            || !matches!(
                receipt.framing_rule,
                FramingKind::Delimiter { .. } | FramingKind::LengthPrefix { .. }
            )
            || !runs.matches(receipt.input_node, |(size, digest)| {
                *size == length && digest == receipt.input_sha256
            })?
        {
            return Err(invalid("invalid materialized frame content summary"));
        }
        let end = match (receipt.status, receipt.trailing) {
            ("complete", None) => length,
            ("incomplete_tail" | "invalid_candidate", Some(tail))
                if tail.start < length && tail.end == length =>
            {
                tail.start
            }
            _ => return Err(invalid("inconsistent materialized frame tail")),
        };
        Ok(Self {
            input: receipt.input_node,
            report: report_node,
            next: 0,
            start: 0,
            end,
            length,
            negatives: summary.content_negative,
            inconclusive: summary.inconclusive,
            observed_limits: 0,
            forwarded: summary.forwarded,
            linked: false,
            selected: false,
        })
    }

    pub(super) fn link(&mut self, from: u64, selection: bool, observed: bool) -> io::Result<()> {
        let (id, linked) = if selection {
            (self.report, &mut self.selected)
        } else {
            (self.input, &mut self.linked)
        };
        if !observed || *linked || from != id {
            return Err(invalid("incorrect screened frame origin"));
        }
        *linked = true;
        Ok(())
    }

    pub(super) fn materialize(&mut self, segment: &Segment) -> io::Result<()> {
        if segment.input_node != self.input || segment.stream_start != self.start {
            return Err(invalid("screened frame byte sequence is not contiguous"));
        }
        match (segment.frame_index, segment.content_negative) {
            (Some(index), Some(negative))
                if index == self.next && segment.stream_end <= self.end =>
            {
                let limited =
                    segment.omitted_region_bytes.is_some() || segment.omitted_regions.is_some();
                if (negative || limited)
                    && segment.stream_end - self.start > super::partition::PAGE_BYTES
                {
                    return Err(invalid("oversized frame claimed a bounded content check"));
                }
                let remaining = if negative {
                    &mut self.negatives
                } else if limited {
                    self.observed_limits += 1;
                    &mut self.inconclusive
                } else {
                    &mut self.forwarded
                };
                *remaining = remaining
                    .checked_sub(1)
                    .ok_or_else(|| invalid("extra screened frame disposition"))?;
                self.next += 1;
            }
            (None, None)
                if (segment.stream_start, segment.stream_end) == (self.end, self.length) => {}
            _ => return Err(invalid("incorrect screened frame disposition or ordinal")),
        }
        self.start = segment.stream_end;
        Ok(())
    }

    pub(super) fn finish(self, totals: &mut Totals) -> io::Result<()> {
        if !self.linked
            || !self.selected
            || self.negatives != 0
            || self.inconclusive != 0
            || self.forwarded != 0
            || self.start != self.length
        {
            return Err(invalid("incomplete materialized frame content evidence"));
        }
        totals.inconclusive = totals
            .inconclusive
            .checked_add(self.observed_limits as u64)
            .ok_or_else(|| invalid("inconclusive frame count overflow"))?;
        Ok(())
    }
}
