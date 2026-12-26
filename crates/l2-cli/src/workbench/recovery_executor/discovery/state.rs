use crate::workbench::recovery_executor::{
    PROPOSED_BY_REASON, RecoveryCandidateId, RecoveryExecutionError, evidence::add_transaction_edge,
};
use l2_workbench::{
    derivation::Recipe,
    evidence::{Case, Edge, EvidenceStatus},
};
use std::{collections::HashSet, hash::Hash};

pub(in crate::workbench::recovery_executor) fn add_transform_proposal_edges(
    case: &mut Case,
    transform_receipt: u64,
    proposal_receipts: &[u64],
) -> Result<(), RecoveryExecutionError> {
    for proposal_receipt in proposal_receipts {
        add_transaction_edge(
            case,
            Edge {
                from: transform_receipt,
                to: *proposal_receipt,
                relation: "proposed_by".to_owned(),
                status: EvidenceStatus::Unresolved,
                reason: PROPOSED_BY_REASON.to_owned(),
            },
        )?;
    }
    Ok(())
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor) struct TransformDiscoveryState {
    pub(super) contexts: OrderedUnique<TransformDiscoveryContext>,
    pub(super) report_node: Option<u64>,
    pub(super) recipes: Vec<Recipe>,
}

/// Keep first-seen values in order while using a hash set for membership checks
pub(in crate::workbench::recovery_executor) struct OrderedUnique<T> {
    ordered: Vec<T>,
    membership: HashSet<T>,
}

impl<T: serde::Serialize> serde::Serialize for OrderedUnique<T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.ordered.serialize(serializer)
    }
}

impl<'de, T: serde::Deserialize<'de> + Eq + Hash + Clone> serde::Deserialize<'de>
    for OrderedUnique<T>
{
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let ordered = Vec::<T>::deserialize(deserializer)?;
        let mut membership = HashSet::new();
        membership
            .try_reserve(ordered.len())
            .map_err(serde::de::Error::custom)?;
        for value in &ordered {
            if !membership.insert(value.clone()) {
                return Err(serde::de::Error::custom(
                    "repeated ordered checkpoint value",
                ));
            }
        }
        Ok(Self {
            ordered,
            membership,
        })
    }
}

impl<T> Default for OrderedUnique<T> {
    fn default() -> Self {
        Self {
            ordered: Vec::new(),
            membership: HashSet::new(),
        }
    }
}

impl<T: Eq + Hash + Clone> OrderedUnique<T> {
    pub(in crate::workbench::recovery_executor) fn contains(&self, value: &T) -> bool {
        self.membership.contains(value)
    }

    pub(in crate::workbench::recovery_executor) fn try_insert(
        &mut self,
        value: T,
    ) -> Result<bool, std::collections::TryReserveError> {
        if self.membership.contains(&value) {
            return Ok(false);
        }

        self.ordered.try_reserve(1)?;
        self.membership.try_reserve(1)?;
        if !self.membership.insert(value.clone()) {
            return Ok(false);
        }
        self.ordered.push(value);
        Ok(true)
    }

    pub(in crate::workbench::recovery_executor) fn as_slice(&self) -> &[T] {
        &self.ordered
    }
}

/// Track the committed receipt prefix for one terminal transform receipt
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(in crate::workbench::recovery_executor) struct OrderedProposalReceipts {
    receipts: OrderedUnique<u64>,
    linked_transform_receipt: Option<u64>,
    linked_count: usize,
    blocked_link: Option<BlockedProposalLink>,
}

#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
struct BlockedProposalLink {
    transform_receipt: u64,
    omission_index: usize,
}

impl OrderedProposalReceipts {
    pub(in crate::workbench::recovery_executor) fn try_insert(
        &mut self,
        receipt: u64,
    ) -> Result<bool, std::collections::TryReserveError> {
        self.receipts.try_insert(receipt)
    }

    pub(in crate::workbench::recovery_executor) fn pending_for(
        &self,
        transform_receipt: u64,
    ) -> Option<&[u64]> {
        let linked_count = if self.linked_transform_receipt == Some(transform_receipt) {
            self.linked_count
        } else {
            0
        };
        self.receipts.as_slice().get(linked_count..)
    }

    pub(in crate::workbench::recovery_executor) fn mark_linked(&mut self, transform_receipt: u64) {
        self.linked_transform_receipt = Some(transform_receipt);
        self.linked_count = self.receipts.as_slice().len();
    }

    pub(super) fn blocked_omission_index(&self, transform_receipt: u64) -> Option<usize> {
        self.blocked_link
            .filter(|blocked| blocked.transform_receipt == transform_receipt)
            .map(|blocked| blocked.omission_index)
    }

    pub(super) const fn mark_blocked(&mut self, transform_receipt: u64, omission_index: usize) {
        self.blocked_link = Some(BlockedProposalLink {
            transform_receipt,
            omission_index,
        });
    }
}

#[derive(Clone, Copy, Eq, Hash, PartialEq, serde::Serialize, serde::Deserialize)]
pub(super) struct TransformDiscoveryContext {
    pub(super) byte_parent: Option<RecoveryCandidateId>,
    pub(super) input_node: u64,
}
