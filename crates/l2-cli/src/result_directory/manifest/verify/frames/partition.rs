//! Verify the page index, per-page bitmaps and materialized frame ordinals

mod bitmaps;

use super::{BlockedFrame, Index, Node, Totals, bounded, decoded::Decoded, details, invalid, io};
use l2_workbench::protocol::{ByteOrder, LengthMeaning};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

// Version-one framing pages end at the last whole frame within 4096 bytes
// This is a property of the wire format, independent of current recovery job settings
pub(super) const PAGE_BYTES: usize = 4096;

#[derive(Deserialize)]
struct Receipt<'a> {
    input_node: u64,
    input_length: usize,
    input_sha256: &'a str,
    frame_width: usize,
    frame_count: usize,
    page_count: usize,
    individually_materialized: Option<usize>,
    distinct_contents: Option<usize>,
    record_eligibility: Option<&'a str>,
    framing_rule: Rule,
    status: &'a str,
    trailing: Option<Tail>,
}

#[derive(Clone, Copy, Deserialize, Serialize, Eq, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Rule {
    FixedSize {
        bytes: usize,
    },
    Delimiter {
        byte: u8,
    },
    LengthPrefix {
        offset: usize,
        width: usize,
        byte_order: ByteOrder,
        meaning: LengthMeaning,
    },
}

impl Rule {
    // Check that a frame of this size can contain and encode its own length
    // Materialization and checkpoint restoration check the original bytes
    fn allows_stride(self, stride: usize) -> bool {
        match self {
            Self::FixedSize { bytes } => bytes == stride,
            Self::Delimiter { .. } => true,
            Self::LengthPrefix {
                offset,
                width,
                meaning,
                ..
            } => {
                let Some(end) = offset.checked_add(width).filter(|&end| end <= stride) else {
                    return false;
                };
                let length = match meaning {
                    LengthMeaning::WholeMessage => stride,
                    LengthMeaning::BytesAfterField => stride - end,
                };
                matches!(width, 2 | 4 | 8) || (width == 1 && u8::try_from(length).is_ok())
            }
        }
    }
}

#[derive(Deserialize, PartialEq)]
struct Tail {
    start: usize,
    end: usize,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Page {
    version: u8,
    input_node: u64,
    first_frame: usize,
    frame_count: usize,
    stream_start: usize,
    stream_end: usize,
    delimiter_byte: Option<u8>,
    length_prefix: Option<Rule>,
    #[serde(deserialize_with = "bounded::deserialize_limited_string::<_,64>")]
    sha256: String,
}

#[derive(Deserialize, Serialize)]
struct Analysis {
    version: u8,
    input_node: u64,
    first_frame: usize,
    end_frame: usize,
    frame_width: usize,
    content_negative: usize,
    scheduled_children: usize,
    inconclusive: usize,
    transform_discovery: bool,
    checked_frames: Option<usize>,
    checked_outputs: Option<usize>,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Segment {
    pub(super) input_node: u64,
    pub(super) frame_index: Option<usize>,
    pub(super) stream_start: usize,
    pub(super) stream_end: usize,
    pub(super) content_negative: Option<bool>,
    pub(super) omitted_region_bytes: Option<usize>,
    pub(super) omitted_regions: Option<usize>,
    #[serde(default)]
    representative: Option<String>,
}

impl Segment {
    pub(super) fn new(node: &Node, length: Option<usize>) -> io::Result<Self> {
        let mut segment: Self = details(node)?;
        if [segment.omitted_region_bytes, segment.omitted_regions]
            .into_iter()
            .flatten()
            .any(|omitted| omitted == 0 || segment.content_negative != Some(false))
            || segment.representative.is_some()
            || segment.stream_end <= segment.stream_start
            || Some(segment.stream_end - segment.stream_start) != length
            || (node.kind == "custom_protocol_framing_tail") != segment.frame_index.is_none()
        {
            return Err(invalid("materialized byte range differs from blob"));
        }
        if node.kind == "paged_frame_content" {
            segment.representative.clone_from(&node.blob);
        } else if node
            .details
            .get("sha256")
            .and_then(serde_json::Value::as_str)
            != node
                .blob
                .as_deref()
                .and_then(|id| id.strip_prefix("sha256:"))
        {
            return Err(invalid("materialized digest differs from blob"));
        }
        Ok(segment)
    }
}

#[derive(Deserialize, Serialize)]
pub(super) struct Partition {
    pub(super) input: u64,
    pub(super) linked: bool,
    length: usize,
    width: usize,
    rule: Rule,
    count: usize,
    prefix: usize,
    distinct: Option<usize>,
    representatives: HashSet<String>,
    indexed: usize,
    tail: bool,
    previous: Option<usize>,
    children: usize,
    decoded: bool,
    // Share one mask per page once unresolved and checked frames are disjoint
    non_promoted: BTreeMap<usize, Vec<u8>>,
    gap_end: usize,
    checked_end: usize,
    checked_frames: usize,
    checked_outputs: usize,
    inconclusive: usize,
    analysis: Option<Analysis>,
    blocked: Option<BlockedFrame>,
}

impl Partition {
    pub(super) fn new(
        node: &Node,
        runs: &Index<(usize, String)>,
        blocked: Option<BlockedFrame>,
        decoded: &mut Decoded,
    ) -> io::Result<Self> {
        let r: Receipt<'_> = details(node)?;
        let width = r.frame_width;
        let count = r.frame_count;
        let length = r.input_length;
        if !(1..=PAGE_BYTES).contains(&width)
            || !r.framing_rule.allows_stride(width)
            || count == 0
            || count != length / width
            || r.page_count != count.div_ceil(PAGE_BYTES / width)
            || !runs.matches(r.input_node, |(size, digest)| {
                *size == length && digest == r.input_sha256
            })?
        {
            return Err(invalid("receipt differs from its fixed-width input"));
        }
        let start = count * width;
        let tail = (start < length).then_some(Tail { start, end: length });
        if r.status
            != if tail.is_some() {
                "incomplete_tail"
            } else {
                "complete"
            }
            || r.trailing != tail
        {
            return Err(invalid("receipt tail differs from remaining bytes"));
        }
        let prefix = match (
            width,
            node.kind.as_str(),
            r.individually_materialized,
            r.distinct_contents,
        ) {
            (1, "paged_framing_receipt", None, Some(n)) if (1..=count.min(256)).contains(&n) => {
                count
            }
            // Indexed bytes require a complete analysis or explicit blocked
            // suffix. They cannot also claim distinct representatives
            (1, "paged_framing_receipt", Some(0), None)
                if r.record_eligibility == Some("no_disjoint_identifier_and_sequence") =>
            {
                0
            }
            (2.., "custom_protocol_framing_receipt", Some(n), None)
                if n <= count.min(PAGE_BYTES / width) =>
            {
                n
            }
            _ => return Err(invalid("invalid materialized prefix")),
        };
        Ok(Self {
            input: r.input_node,
            linked: false,
            length,
            width,
            rule: r.framing_rule,
            count,
            prefix,
            distinct: r.distinct_contents,
            representatives: HashSet::new(),
            indexed: 0,
            tail: false,
            previous: None,
            children: 0,
            decoded: decoded.require(r.input_node)?,
            non_promoted: BTreeMap::new(),
            gap_end: 0,
            checked_end: 0,
            checked_frames: 0,
            checked_outputs: 0,
            inconclusive: 0,
            analysis: None,
            blocked,
        })
    }

    pub(super) const fn matches_run(&self, run: &crate::workbench::RecordRun) -> bool {
        self.width > 1
            && self.input == run.input_node
            && self.width == run.frame_width
            && self.count == run.frame_count
    }

    const fn stride(&self) -> usize {
        PAGE_BYTES / self.width
    }

    pub(super) fn page(&mut self, page: &Page) -> io::Result<()> {
        let size = (self.count - self.indexed).min(self.stride());
        let end = self.indexed + size;
        let (delimiter, prefix) = match self.rule {
            Rule::FixedSize { .. } => (None, None),
            Rule::Delimiter { byte } => (Some(byte), None),
            rule @ Rule::LengthPrefix { .. } => (None, Some(rule)),
        };
        if page.version != 1
            || size == 0
            || page.input_node != self.input
            || page.delimiter_byte != delimiter
            || page.length_prefix != prefix
            || page.first_frame != self.indexed
            || page.frame_count != size
            || page.stream_start != self.indexed * self.width
            || page.stream_end != end * self.width
            || !bounded::is_lowercase_sha256(&page.sha256)
        {
            return Err(invalid("incorrect or overlapping page index"));
        }
        self.indexed = end;
        Ok(())
    }

    pub(super) fn analysis(&mut self, node: &Node) -> io::Result<()> {
        let a: Analysis = details(node)?;
        // Old summaries without terminal checks have neither counter
        let checked = self.checked_frames != 0;
        if a.checked_frames != checked.then_some(self.checked_frames)
            || a.checked_outputs != checked.then_some(self.checked_outputs)
            || (!checked
                && ["checked_frames", "checked_outputs"]
                    .iter()
                    .any(|key| node.details.get(key).is_some()))
            || self.checked_frames > a.content_negative
            || (!a.transform_discovery && (checked || a.inconclusive != 0))
        {
            return Err(invalid(
                "terminal transform totals differ from retained checks",
            ));
        }
        if self.analysis.is_some()
            || self.blocked.is_some()
            || self.prefix == self.count
            || a.version != 1
            || a.input_node != self.input
            || a.first_frame != self.prefix
            || a.end_frame != self.count
            || a.frame_width != self.width
            || a.content_negative
                .checked_add(a.scheduled_children)
                .and_then(|n| n.checked_add(a.inconclusive))
                != Some(self.count - self.prefix)
        {
            return Err(invalid("incorrect analysis interval or dispositions"));
        }
        self.analysis = Some(a);
        Ok(())
    }

    pub(super) fn materialize(&mut self, segment: Segment) -> io::Result<()> {
        if segment.input_node != self.input {
            return Err(invalid("segment refers to a different input"));
        }
        let Some(index) = segment.frame_index else {
            if self.tail
                || segment.stream_start != self.count * self.width
                || segment.stream_end != self.length
            {
                return Err(invalid("incorrect tail range"));
            }
            self.tail = true;
            return Ok(());
        };
        if index >= self.count
            || segment.stream_start != index * self.width
            || segment.stream_end != (index + 1) * self.width
            || self.previous.is_some_and(|prior| prior >= index)
            || self.distinct.is_some() != segment.representative.is_some()
        {
            return Err(invalid("incorrect or repeated frame ordinal"));
        }
        if let Some(digest) = segment.representative {
            if !self.representatives.insert(digest) {
                return Err(invalid("repeated single-byte representative"));
            }
        } else if self.children < self.prefix {
            if index != self.children {
                return Err(invalid("missing materialized prefix frame"));
            }
        } else if let Some((&start, bits)) = self.non_promoted.range(..=index).next_back() {
            let bit = index - start;
            if bits.get(bit / 8).is_some_and(|b| b & (1 << (bit % 8)) != 0) {
                return Err(invalid(
                    "promoted frame also marked checked or inconclusive",
                ));
            }
        }
        self.previous = Some(index);
        self.children += 1;
        Ok(())
    }

    pub(super) fn finish(self, totals: &mut Totals, legacy: bool) -> io::Result<()> {
        let has_tail = !self.length.is_multiple_of(self.width);
        if !self.linked
            || self.indexed != self.count
            || self.tail != has_tail
            || self.distinct.is_some_and(|n| n != self.children)
            || (self.width > 1 && self.children < self.prefix)
        {
            return Err(invalid("incomplete page index, tail or prefix"));
        }
        totals.inconclusive = add(totals.inconclusive, self.inconclusive)?;
        if self.prefix == self.count {
            if self.blocked.is_some() {
                return Err(invalid("fully materialized receipt marked blocked"));
            }
        } else if let Some(a) = self.analysis {
            if a.scheduled_children != self.children - self.prefix
                || a.inconclusive != self.inconclusive
            {
                return Err(invalid("dispositions differ from children or gap maps"));
            }
        } else {
            self.check_suffix(totals, legacy)?;
        }
        Ok(())
    }

    fn check_suffix(&self, totals: &mut Totals, legacy: bool) -> io::Result<()> {
        // Children, gaps and terminal checks commit with the entire page
        let stride = self.stride();
        let observed = self
            .previous
            .map_or(0, |index| index + 1)
            .max(self.gap_end)
            .max(self.checked_end);
        let lower = if observed <= self.prefix {
            self.prefix
        } else {
            observed
                .checked_next_multiple_of(stride)
                .ok_or_else(|| invalid("page boundary overflow"))?
        };
        if lower >= self.count {
            return Err(invalid("missing completed analysis"));
        }
        if let Some(entry) = &self.blocked {
            let cursor = entry.analyzed_prefix;
            if cursor < lower
                || cursor >= self.count
                || self.count - cursor != entry.deferred
                || !(cursor == self.prefix || cursor.is_multiple_of(stride))
            {
                return Err(invalid("incorrect blocked interval"));
            }
            totals.deferred = add(totals.deferred, entry.deferred)?;
            totals.maximum = add(totals.maximum, entry.deferred)?;
        } else if legacy {
            // Older v7 scopes retained only the aggregate unexamined count
            let latest = ((self.count - 1) / stride * stride).max(self.prefix);
            totals.deferred = add(totals.deferred, self.count - latest)?;
            totals.maximum = add(totals.maximum, self.count - lower)?;
            totals.estimated = true;
        } else {
            return Err(invalid("missing blocked interval"));
        }
        Ok(())
    }
}

fn add(total: u64, count: usize) -> io::Result<u64> {
    total
        .checked_add(u64::try_from(count).map_err(io::Error::other)?)
        .ok_or_else(|| invalid("occurrence count overflow"))
}
