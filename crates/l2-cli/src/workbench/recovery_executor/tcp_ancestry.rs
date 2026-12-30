//! Resolve TCP ancestry only when its recorded parent links are unique

use super::case_input::{ParentIndex, ParentObservation, observe_parent};
use l2_workbench::evidence::{Case, EvidenceStatus, RetainedEdge};

#[cfg(test)]
#[path = "../../../tests/workbench/recovery_executor/tcp_ancestry.rs"]
mod tests;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct TcpAncestry {
    pub(super) direction_node_id: u64,
    pub(super) direction_contains_status: EvidenceStatus,
    pub(super) episode_node_id: u64,
    pub(super) episode_contains_status: EvidenceStatus,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum TcpAncestryError {
    Missing,
    Ambiguous,
    Invalid,
}

#[derive(Default)]
pub(super) struct TcpAncestryIndex {
    direction_parents: ParentIndex,
    episode_parents: ParentIndex,
}

impl TcpAncestryIndex {
    pub(super) fn index_edge_in_case(
        &mut self,
        edge: &RetainedEdge,
        case: &Case,
    ) -> Result<(), std::collections::TryReserveError> {
        if edge.relation != "contains" {
            return Ok(());
        }
        let (Some(parent), Some(child)) = (case.node(edge.from), case.node(edge.to)) else {
            return Ok(());
        };
        let parents = match (parent.kind.as_str(), child.kind.as_str()) {
            ("tcp_direction", "tcp_byte_run") => &mut self.direction_parents,
            ("tcp_episode", "tcp_direction") => &mut self.episode_parents,
            _ => return Ok(()),
        };
        observe_parent(parents, edge)
    }

    pub(super) fn resolve_run(&self, run_id: u64) -> Result<TcpAncestry, TcpAncestryError> {
        let (direction, direction_status) = unique_parent(&self.direction_parents, run_id)?;
        if direction_status != EvidenceStatus::Observed {
            return Err(TcpAncestryError::Invalid);
        }
        let (episode, episode_status) = unique_parent(&self.episode_parents, direction)?;
        if !episode_context_status(episode_status) {
            return Err(TcpAncestryError::Invalid);
        }
        Ok(TcpAncestry {
            direction_node_id: direction,
            direction_contains_status: direction_status,
            episode_node_id: episode,
            episode_contains_status: episode_status,
        })
    }
}

fn unique_parent(
    parents: &ParentIndex,
    child_id: u64,
) -> Result<(u64, EvidenceStatus), TcpAncestryError> {
    match parents.get(&child_id).copied() {
        None => Err(TcpAncestryError::Missing),
        Some(ParentObservation::Unique(id, status)) => Ok((id, status)),
        Some(ParentObservation::Ambiguous) => Err(TcpAncestryError::Ambiguous),
    }
}

const fn episode_context_status(status: EvidenceStatus) -> bool {
    matches!(
        status,
        EvidenceStatus::Observed | EvidenceStatus::Hypothesis
    )
}
