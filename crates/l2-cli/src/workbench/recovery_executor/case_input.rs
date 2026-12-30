//! Shared Case-graph input resolution, error context, and reservation helpers

use super::{RecoveryExecutionError, RecoveryStage};
use l2_workbench::{
    evidence::{Blob, Case, EvidenceStatus, Node, RetainedEdge},
    protocol::Direction,
};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet, TryReserveError},
    error::Error,
    fmt,
    hash::Hash,
};

#[derive(Debug)]
struct ContextError {
    message: &'static str,
    source: Box<dyn Error>,
}

impl fmt::Display for ContextError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.message, self.source)
    }
}

impl Error for ContextError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.source.as_ref())
    }
}

pub(super) fn operational(
    stage: RecoveryStage,
    message: &'static str,
    source: impl Error + 'static,
) -> RecoveryExecutionError {
    RecoveryExecutionError::Operational {
        stage,
        source: Box::new(ContextError {
            message,
            source: Box::new(source),
        }),
    }
}

pub(super) fn invalid_policy(message: &'static str) -> RecoveryExecutionError {
    RecoveryExecutionError::InvalidPolicy(message.to_owned())
}

pub(super) fn try_clone_string(value: &str) -> Result<String, TryReserveError> {
    let mut copy = String::new();
    copy.try_reserve_exact(value.len())?;
    copy.push_str(value);
    Ok(copy)
}

pub(super) fn vec_with_exact<T>(
    len: usize,
    stage: RecoveryStage,
    message: &'static str,
) -> Result<Vec<T>, RecoveryExecutionError> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(len)
        .map_err(|source| operational(stage, message, source))?;
    Ok(values)
}

pub(super) fn map_with_capacity<K: Eq + Hash, V>(
    len: usize,
    stage: RecoveryStage,
    message: &'static str,
) -> Result<HashMap<K, V>, RecoveryExecutionError> {
    let mut map = HashMap::new();
    map.try_reserve(len)
        .map_err(|source| operational(stage, message, source))?;
    Ok(map)
}

pub(super) fn set_with_capacity<T: Eq + Hash>(
    len: usize,
    stage: RecoveryStage,
    message: &'static str,
) -> Result<HashSet<T>, RecoveryExecutionError> {
    let mut set = HashSet::new();
    set.try_reserve(len)
        .map_err(|source| operational(stage, message, source))?;
    Ok(set)
}

// The absence of a key represents a missing parent. Every additional
// observation is ambiguous, including an identical retransmitted link
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ParentObservation {
    Unique(u64, EvidenceStatus),
    Ambiguous,
}

pub(super) type ParentIndex = HashMap<u64, ParentObservation>;

pub(super) fn observe_parent(
    index: &mut ParentIndex,
    edge: &RetainedEdge,
) -> Result<(), TryReserveError> {
    if let Some(previous) = index.get_mut(&edge.to) {
        *previous = ParentObservation::Ambiguous;
    } else {
        index.try_reserve(1)?;
        index.insert(edge.to, ParentObservation::Unique(edge.from, edge.status));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SourceError {
    Missing,
    Mixed,
}

pub(super) fn exact_source(node: &Node) -> Result<&str, SourceError> {
    let mut sources = node.ranges.iter().map(|range| range.source.as_str());
    let Some(first) = sources.next() else {
        return Err(SourceError::Missing);
    };
    if sources.any(|candidate| candidate != first) {
        return Err(SourceError::Mixed);
    }
    Ok(first)
}

pub(super) struct ResolvedTcpEpisode<'a> {
    pub(super) direction: Direction,
    pub(super) first_packet: u64,
    pub(super) scope: &'a Value,
    pub(super) endpoints: &'a [Value],
}

pub(super) fn resolve_tcp_episode<'a>(
    episode: &'a Node,
    direction_node: &Node,
) -> Option<ResolvedTcpEpisode<'a>> {
    if episode.details.get("generation_ambiguous") != Some(&Value::Bool(false))
        || direction_node.details.get("sequence_ambiguous") != Some(&Value::Bool(false))
    {
        return None;
    }
    let endpoints = episode.details.get("endpoints")?.as_array()?;
    let [first, second] = endpoints.as_slice() else {
        return None;
    };
    let source = direction_node.details.get("source")?;
    let destination = direction_node.details.get("destination")?;
    let direction = if source == first && destination == second {
        Direction::FirstToSecond
    } else if source == second && destination == first {
        Direction::SecondToFirst
    } else {
        return None;
    };
    let scope = episode.details.get("scope")?;
    let first_packet = episode.details.get("first_packet")?.as_u64()?;
    Some(ResolvedTcpEpisode {
        direction,
        first_packet,
        scope,
        endpoints: endpoints.as_slice(),
    })
}

pub(super) fn json_usize(value: &Value, key: &str) -> Option<usize> {
    usize::try_from(value.get(key)?.as_u64()?).ok()
}

pub(super) fn node_blob(case: &Case, node_id: u64) -> Option<&Blob> {
    let blob_id = case.node(node_id)?.blob.as_deref()?;
    case.blob(blob_id)
}

pub(super) fn add_work(
    total: usize,
    delta: usize,
    message: &'static str,
) -> Result<usize, RecoveryExecutionError> {
    total
        .checked_add(delta)
        .ok_or_else(|| invalid_policy(message))
}

pub(super) fn serialized_json_len(
    value: &impl serde::Serialize,
    stage: RecoveryStage,
    message: &'static str,
) -> Result<usize, RecoveryExecutionError> {
    let mut counter = crate::io_writers::BoundedCounter::new(usize::MAX, "json");
    serde_json::to_writer(&mut counter, value)
        .map_err(|source| operational(stage, message, source))?;
    Ok(counter.written())
}
