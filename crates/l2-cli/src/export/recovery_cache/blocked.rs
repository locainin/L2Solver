//! Preserve the exact unexamined suffix of each interrupted fixed-width analysis

use super::{MemoryLease, Result, invalid_cache};
use crate::workbench::RecoveryOmission;
use l2_workbench::evidence::Case;
use serde::{Deserialize, Serialize};
use serde_json::Value;

// Keep this outside the graph so a full graph cannot suppress its own missing coverage
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockedFrame {
    pub(crate) receipt_node: u64,
    pub(crate) analyzed_prefix: usize,
    pub(crate) deferred: usize,
}

pub(super) fn capture(
    omissions: &[RecoveryOmission],
    memory: &mut Option<MemoryLease>,
) -> Result<Vec<BlockedFrame>> {
    let entries = omissions.iter().filter_map(|entry| match *entry {
        RecoveryOmission::PagedFrameAnalysis {
            receipt_node,
            analyzed_prefix,
            deferred,
            ..
        } => Some(BlockedFrame {
            receipt_node,
            analyzed_prefix,
            deferred,
        }),
        _ => None,
    });
    let mut result = allocate(entries.clone().count(), memory)?;
    result.extend(entries);
    Ok(result)
}

pub(super) fn restore(
    metadata: &Value,
    memory: &mut Option<MemoryLease>,
) -> Result<Vec<BlockedFrame>> {
    let Some(value) = metadata.get("blocked_frames") else {
        return Ok(Vec::new());
    };
    let entries = value
        .as_array()
        .ok_or_else(|| invalid_cache("cached blocked frame intervals are not an array"))?;
    let mut result = allocate(entries.len(), memory)?;
    for entry in entries {
        result.push(BlockedFrame::deserialize(entry)?);
    }
    Ok(result)
}

fn allocate(count: usize, memory: &mut Option<MemoryLease>) -> Result<Vec<BlockedFrame>> {
    if count > Case::MAX_PAGED_NODES {
        return Err(invalid_cache("too many blocked frame intervals"));
    }
    let mut result = Vec::new();
    if let Some(lease) = memory {
        // Include the temporary JSON scope alongside the retained compact intervals
        let bytes = count
            .checked_mul(size_of::<BlockedFrame>() + 1024)
            .ok_or("blocked frame size overflow")?;
        lease.try_resize(
            lease
                .bytes()
                .checked_add(u64::try_from(bytes)?)
                .ok_or("blocked frame size overflow")?,
        )?;
    }
    result.try_reserve_exact(count)?;
    Ok(result)
}

pub(super) fn check(entries: &mut [BlockedFrame], expected: u64) -> Result<()> {
    // Sort by receipt so duplicate detection needs no additional allocation
    entries.sort_unstable_by_key(|entry| entry.receipt_node);
    let mut prior = 0;
    let mut remaining = expected;
    for entry in entries {
        if entry.receipt_node <= prior
            || entry.deferred == 0
            || entry.analyzed_prefix.checked_add(entry.deferred).is_none()
        {
            return Err(invalid_cache("invalid blocked frame interval"));
        }
        prior = entry.receipt_node;
        remaining = remaining
            .checked_sub(u64::try_from(entry.deferred)?)
            .ok_or_else(|| invalid_cache("excess blocked frames"))?;
    }
    if remaining != 0 {
        return Err(invalid_cache("missing blocked frames"));
    }
    Ok(())
}
