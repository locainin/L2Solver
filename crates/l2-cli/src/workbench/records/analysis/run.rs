//! Ordered record views over immutable fixed-width evidence

use super::{ByteRange, Case, Cow, RecordError, RecordLimits, SelectedInput};
use l2_workbench::evidence::Node;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordRun {
    pub input_node: u64,
    pub receipt_node: u64,
    pub frame_width: usize,
    pub frame_count: usize,
    pub selected: usize,
    // A uniform schema selects every complete frame
    pub selector: Option<(ByteRange, Vec<u8>)>,
}

impl RecordRun {
    pub const KIND: &str = "record_application_run";

    // Small runs keep their explicit input descriptors and the existing JSON format
    pub(in crate::workbench) const INLINE_FRAMES: usize = 4096;

    // Only a declared, strictly shorter remainder may lie outside the indexed run
    pub(in crate::workbench) fn matches_layout(
        details: &serde_json::Value,
        width: usize,
        count: usize,
        length: usize,
    ) -> bool {
        let number = |key| {
            details
                .get(key)
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
        };
        if width < 2
            || count != length / width
            || number("frame_width") != Some(width)
            || number("frame_count") != Some(count)
            || number("input_length") != Some(length)
        {
            return false;
        }
        let end = width * count;
        let status = details.get("status").and_then(serde_json::Value::as_str);
        let tail = details.get("trailing").filter(|v| !v.is_null());
        if length == end {
            status == Some("complete") && tail.is_none()
        } else {
            status == Some("incomplete_tail")
                && tail.and_then(|v| ByteRange::deserialize(v).ok())
                    == Some(ByteRange {
                        start: end,
                        end: length,
                    })
        }
    }

    // A compact run can replace every individual child. Check the decoder's
    // chain before counting a selection and again when replaying it from a Case
    pub(in crate::workbench) fn matches_decoded_source(
        case: &Case,
        input_node: u64,
        details: &serde_json::Value,
    ) -> bool {
        let Some(input) = case
            .node(input_node)
            .filter(|node| node.kind == "decoding_output")
        else {
            return false;
        };
        let Ok((blob, bytes)) =
            crate::workbench::framing_materialize::contextual_bytes(case, input)
        else {
            return false;
        };
        let digest = details
            .get("input_sha256")
            .and_then(serde_json::Value::as_str);
        digest.is_some()
            && digest == blob.strip_prefix("sha256:")
            && details.get("framing_rule").is_some()
            && details
                .get("input_length")
                .and_then(serde_json::Value::as_u64)
                == u64::try_from(bytes.len()).ok()
    }

    // Count only complete frames. A partial tail does not create a record page
    pub fn page_count(&self) -> Option<usize> {
        let frames =
            crate::workbench::framing_materialize::PAGE_BYTES.checked_div(self.frame_width)?;
        (frames > 0).then(|| self.frame_count.div_ceil(frames))
    }

    pub fn valid_selection(&self) -> bool {
        if !(1..=self.frame_count).contains(&self.selected) {
            return false;
        }
        match &self.selector {
            None => self.selected == self.frame_count,
            Some((range, value)) => {
                !value.is_empty()
                    && range.end <= self.frame_width
                    && range.end.checked_sub(range.start) == Some(value.len())
            }
        }
    }

    pub(super) fn selects(&self, frame: &[u8]) -> bool {
        self.selector.as_ref().is_none_or(|(range, value)| {
            frame.get(range.start..range.end) == Some(value.as_slice())
        })
    }

    pub(super) fn validate(
        &self,
        case: &Case,
        node: &Node,
        bytes: &[u8],
    ) -> Result<(), RecordError> {
        let receipt = case
            .node(self.receipt_node)
            .ok_or(RecordError::InvalidReport)?;
        if let Some(value) = receipt.details.get("framing_rule") {
            let rule = l2_workbench::protocol::FramingKind::deserialize(value)
                .map_err(|_| RecordError::InvalidReport)?;
            if crate::workbench::framing_materialize::indexed_width(bytes, &rule)
                != Some(self.frame_width)
            {
                return Err(RecordError::InvalidReport);
            }
        }
        let input = case
            .node(self.input_node)
            .ok_or(RecordError::InvalidReport)?;
        if receipt.kind != "custom_protocol_framing_receipt"
            || receipt
                .details
                .get("input_node")
                .and_then(serde_json::Value::as_u64)
                != Some(self.input_node)
            || input.blob != node.blob
            || !node.ranges.is_empty()
            || (input.kind != "tcp_byte_run"
                && !Self::matches_decoded_source(case, self.input_node, &receipt.details))
            || !Self::matches_layout(
                &receipt.details,
                self.frame_width,
                self.frame_count,
                bytes.len(),
            )
            || !self.valid_selection()
        {
            return Err(RecordError::InvalidReport);
        }
        Ok(())
    }

    pub(super) fn expand<'a>(
        &self,
        case: &Case,
        node: &Node,
        bytes: &'a [u8],
        limits: RecordLimits,
        inputs: &mut Vec<SelectedInput<'a>>,
    ) -> Result<(), RecordError> {
        self.validate(case, node, bytes)?;
        // Bound descriptors before allocating, even for a forged selection count
        let end = inputs
            .len()
            .checked_add(self.selected)
            .ok_or(RecordError::InvalidReport)?;
        let required = end.saturating_mul(size_of::<SelectedInput<'_>>() + 64);
        if required > limits.max_report_bytes {
            return Err(RecordError::ReportTooLarge {
                bytes: required,
                maximum: limits.max_report_bytes,
            });
        }
        inputs
            .try_reserve_exact(self.selected)
            .map_err(|_| RecordError::AllocationFailed)?;
        for (ordinal, frame) in bytes.chunks_exact(self.frame_width).enumerate() {
            if !self.selects(frame) {
                continue;
            }
            if inputs.len() == end {
                return Err(RecordError::InvalidReport);
            }
            inputs.push(SelectedInput {
                node: node.id,
                bytes: frame,
                frame_index: Some(ordinal),
                input_sha256: Cow::Owned(l2_workbench::sha256(frame)),
            });
        }
        if inputs.len() != end {
            return Err(RecordError::InvalidReport);
        }
        Ok(())
    }
}
