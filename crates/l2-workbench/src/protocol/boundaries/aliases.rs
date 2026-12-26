use std::collections::BTreeMap;

use super::next::{NextBoundary, next_boundary};
use crate::protocol::{
    BoundaryAliasGroup, BoundaryCandidate, BoundaryStatus, ByteRange, FramingKind, ProtocolError,
};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct AliasKey {
    frame_count: usize,
    trailing: Option<ByteRange>,
    status: BoundaryStatus,
    fingerprint: [u8; 32],
}

pub(super) struct AliasBucket {
    representative: usize,
    members: Option<Vec<usize>>,
}

pub(super) struct ReportBudget {
    remaining: usize,
}

impl ReportBudget {
    pub(super) const fn new(maximum: usize) -> Self {
        Self { remaining: maximum }
    }

    pub(super) const fn try_charge(&mut self, bytes: usize) -> bool {
        let Some(remaining) = self.remaining.checked_sub(bytes) else {
            return false;
        };
        self.remaining = remaining;
        true
    }
}

pub(super) fn retain_alias_membership(
    bytes: &[u8],
    candidates: &[BoundaryCandidate],
    groups: &mut BTreeMap<AliasKey, Vec<AliasBucket>>,
    candidate_index: usize,
    fingerprint: [u8; 32],
) -> Result<(), ProtocolError> {
    let candidate = candidates
        .get(candidate_index)
        .ok_or(ProtocolError::InvalidLimits)?;
    let key = AliasKey {
        frame_count: candidate.frame_count,
        trailing: candidate.trailing,
        status: candidate.status,
        fingerprint,
    };

    // Fingerprints narrow lookup; the boundary walk confirms that retained candidates really match
    let buckets = groups.entry(key).or_default();
    for bucket in buckets.iter_mut() {
        let representative = candidates
            .get(bucket.representative)
            .ok_or(ProtocolError::InvalidLimits)?;
        if same_partition(bytes, &representative.kind, &candidate.kind) {
            if let Some(members) = bucket.members.as_mut() {
                members
                    .try_reserve(1)
                    .map_err(|_| ProtocolError::AllocationFailed)?;
                members.push(candidate_index);
            } else {
                let mut members = Vec::new();
                members
                    .try_reserve(2)
                    .map_err(|_| ProtocolError::AllocationFailed)?;
                members.push(bucket.representative);
                members.push(candidate_index);
                bucket.members = Some(members);
            }
            return Ok(());
        }
    }

    buckets
        .try_reserve(1)
        .map_err(|_| ProtocolError::AllocationFailed)?;
    buckets.push(AliasBucket {
        representative: candidate_index,
        members: None,
    });
    Ok(())
}

pub(super) fn retain_alias_groups(
    groups: BTreeMap<AliasKey, Vec<AliasBucket>>,
    budget: &mut ReportBudget,
) -> Result<(Vec<BoundaryAliasGroup>, usize), ProtocolError> {
    let mut aliases = Vec::new();
    let mut omitted_alias_candidates = 0_usize;

    for bucket in groups.into_values().flatten() {
        let Some(candidate_indices) = bucket.members else {
            continue;
        };
        let index_bytes = candidate_indices
            .len()
            .checked_mul(std::mem::size_of::<usize>())
            .ok_or(ProtocolError::InvalidLimits)?;
        let group_bytes = std::mem::size_of::<BoundaryAliasGroup>()
            .checked_add(index_bytes)
            .ok_or(ProtocolError::InvalidLimits)?;
        if budget.try_charge(group_bytes) {
            aliases
                .try_reserve(1)
                .map_err(|_| ProtocolError::AllocationFailed)?;
            aliases.push(BoundaryAliasGroup { candidate_indices });
        } else {
            omitted_alias_candidates = omitted_alias_candidates
                .checked_add(candidate_indices.len())
                .ok_or(ProtocolError::InvalidLimits)?;
        }
    }
    Ok((aliases, omitted_alias_candidates))
}

fn same_partition(bytes: &[u8], left: &FramingKind, right: &FramingKind) -> bool {
    let mut left_cursor = 0;
    let mut right_cursor = 0;
    loop {
        if left_cursor == bytes.len() || right_cursor == bytes.len() {
            return left_cursor == right_cursor;
        }
        match (
            next_boundary(bytes, left_cursor, left),
            next_boundary(bytes, right_cursor, right),
        ) {
            (NextBoundary::Frame(left_end), NextBoundary::Frame(right_end))
                if left_end == right_end =>
            {
                left_cursor = left_end;
                right_cursor = right_end;
            }
            (NextBoundary::Incomplete, NextBoundary::Incomplete)
            | (NextBoundary::Invalid, NextBoundary::Invalid) => {
                return left_cursor == right_cursor;
            }
            _ => return false,
        }
    }
}
