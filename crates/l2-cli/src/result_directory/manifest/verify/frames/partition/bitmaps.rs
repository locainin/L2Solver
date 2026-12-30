//! Compact terminal checks and unresolved searches share the same ordinal space

use super::{Deserialize, Node, Partition, bounded, details, invalid, io};
use std::collections::btree_map::Entry;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OrdinalMask<'a> {
    version: u8,
    // The ledger resolves the owner before opening its partition
    #[serde(rename = "receipt_node")]
    _receipt: u64,
    first_frame: usize,
    frame_count: usize,
    encoding: &'a str,
    bitmap_hex: &'a str,
}

#[derive(Deserialize)]
struct Gap<'a> {
    #[serde(flatten, borrow)]
    page: OrdinalMask<'a>,
    inconclusive: usize,
    blocked_reason: Option<&'a str>,
    blocked_bitmap_hex: Option<&'a str>,
}

#[derive(Deserialize)]
struct Terminal<'a> {
    #[serde(flatten, borrow)]
    page: OrdinalMask<'a>,
    input_node: u64,
    checked_frames: usize,
    checked_outputs: usize,
}

impl Partition {
    pub(in super::super) fn gap(&mut self, node: &Node) -> io::Result<()> {
        let gap: Gap<'_> = details(node)?;
        let blocked = match (gap.blocked_reason, gap.blocked_bitmap_hex) {
            (None, None)
                if node.details.get("blocked_reason").is_none()
                    && node.details.get("blocked_bitmap_hex").is_none() =>
            {
                None
            }
            (Some("candidate_limit" | "proposal_limit" | "depth_limit"), Some(mask))
                if self.decoded =>
            {
                Some(mask)
            }
            _ => return Err(invalid("invalid blocked transform reason or bitmap")),
        };
        self.gap_end = self.mark(&gap.page, gap.inconclusive, self.gap_end, blocked)?;
        self.inconclusive += gap.inconclusive;
        Ok(())
    }

    pub(in super::super) fn transform(
        &mut self,
        node: &Node,
        length: Option<usize>,
    ) -> io::Result<()> {
        let checked: Terminal<'_> = details(node)?;
        // Older exports retain only the digest. An explicitly advertised
        // terminal trace uses the publication reader's inline JSON encoding
        if !self.decoded
            || node
                .details
                .get("representation")
                .is_some_and(|kind| kind != "json_blob")
            || checked.input_node != self.input
            || !node
                .blob
                .as_deref()
                .and_then(|id| id.strip_prefix("sha256:"))
                .is_some_and(bounded::is_lowercase_sha256)
            || length.is_none_or(|size| size == 0)
            || checked.checked_outputs < checked.checked_frames
            || checked.checked_outputs > checked.checked_frames.saturating_mul(32)
        {
            return Err(invalid(
                "invalid terminal transform input, trace or output count",
            ));
        }
        self.checked_end = self.mark(
            &checked.page,
            checked.checked_frames,
            self.checked_end,
            None,
        )?;
        // Nonoverlapping frames are bounded by the input length, outputs can exceed it
        self.checked_frames += checked.checked_frames;
        self.checked_outputs = self
            .checked_outputs
            .checked_add(checked.checked_outputs)
            .ok_or_else(|| invalid("terminal transform output count overflow"))?;
        Ok(())
    }

    fn mark(
        &mut self,
        page: &OrdinalMask<'_>,
        marked: usize,
        previous_end: usize,
        blocked: Option<&str>,
    ) -> io::Result<usize> {
        let start = page.first_frame;
        let stride = self.stride();
        if self.analysis.is_some()
            || page.version != 1
            || page.encoding != "bitmap_lsb0"
            || start < self.prefix.max(previous_end)
            || start >= self.count
            || !(start == self.prefix || start.is_multiple_of(stride))
            || page.frame_count != (self.count - start).min(stride - start % stride)
            || page.bitmap_hex.len() != page.frame_count.div_ceil(8) * 2
            || marked == 0
        {
            return Err(invalid("incorrect or overlapping search bitmap interval"));
        }
        let bits = l2_core::hex::decode_hex(page.bitmap_hex)
            .map_err(|_| invalid("invalid search bitmap"))?;
        let remainder = page.frame_count % 8;
        if (remainder != 0 && bits.last().is_some_and(|b| b >> remainder != 0))
            || bits.iter().map(|b| b.count_ones() as usize).sum::<usize>() != marked
        {
            return Err(invalid("incorrect search bitmap padding or count"));
        }
        if let Some(mask) = blocked {
            // Check the original gaps before merging other dispositions for this page
            if mask.len() != page.bitmap_hex.len() {
                return Err(invalid("incorrect blocked bitmap length"));
            }
            let blocked =
                l2_core::hex::decode_hex(mask).map_err(|_| invalid("invalid blocked bitmap"))?;
            if blocked.iter().all(|&byte| byte == 0)
                || blocked.iter().zip(&bits).any(|(b, gap)| b & !gap != 0)
            {
                return Err(invalid("blocked frames must be a nonempty subset of gaps"));
            }
        }
        // Both masks have identical validated boundaries when they share a start
        match self.non_promoted.entry(start) {
            Entry::Vacant(slot) => {
                slot.insert(bits);
            }
            Entry::Occupied(mut slot) => {
                for (prior, new) in slot.get_mut().iter_mut().zip(bits) {
                    if *prior & new != 0 {
                        return Err(invalid("checked transform also marked inconclusive"));
                    }
                    *prior |= new;
                }
            }
        }
        Ok(start + page.frame_count)
    }
}
