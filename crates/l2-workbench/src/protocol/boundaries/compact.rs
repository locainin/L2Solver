//! Lossless continuations for bootstrap reports that outgrow the explicit preview

use super::{
    BoundaryCandidate, FramingKind, NextBoundary, ProtocolError, ReportBudget, next_boundary,
};
use crate::hex::encode_nibble;

pub(super) fn retain_continuations(
    bytes: &[u8],
    candidates: &mut [BoundaryCandidate],
    budget: &mut ReportBudget,
) -> Result<(), ProtocolError> {
    for candidate in candidates {
        if candidate.omitted_frames == 0 {
            continue;
        }
        if matches!(candidate.kind, FramingKind::FixedSize { .. }) {
            // The rule and count encode every subsequent range without another scan
            candidate.additional_fixed_frames = Some(std::mem::take(&mut candidate.omitted_frames));
            continue;
        }
        let mut cursor = candidate.frames.last().map_or(0, |range| range.end);
        while candidate.omitted_frames != 0 {
            let NextBoundary::Frame(end) = next_boundary(bytes, cursor, &candidate.kind) else {
                return Err(ProtocolError::InvalidLimits);
            };
            if !retain_length(
                &mut candidate.additional_lengths_uleb128_hex,
                end - cursor,
                budget,
            )? {
                break;
            }
            candidate.omitted_frames -= 1;
            cursor = end;
        }
    }
    Ok(())
}

fn retain_length(
    output: &mut String,
    mut length: usize,
    budget: &mut ReportBudget,
) -> Result<bool, ProtocolError> {
    // Charge an entire integer before appending so a short budget never splits a range
    let bytes = (usize::BITS - length.leading_zeros()).div_ceil(7) as usize * 2;
    if !budget.try_charge(bytes) {
        return Ok(false);
    }
    output
        .try_reserve(bytes)
        .map_err(|_| ProtocolError::AllocationFailed)?;
    loop {
        let low = length.to_le_bytes()[0] & 0x7f;
        length >>= 7;
        let byte = if length == 0 { low } else { low | 0x80 };
        output.push(char::from(encode_nibble(byte >> 4)));
        output.push(char::from(encode_nibble(byte & 0xf)));
        if length == 0 {
            return Ok(true);
        }
    }
}
