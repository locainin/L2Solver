//! Project validated artifact bytes back to their capture evidence

mod canonical;
mod ranges;

#[cfg(test)]
#[path = "../../tests/export/provenance/canonical_move.rs"]
mod canonical_move_tests;

#[cfg(test)]
pub(super) use canonical::AdmittedArtifactProvenance;
pub(super) use canonical::{ArtifactPublication, artifact_provenance};
pub(super) use ranges::{ArtifactSelection, carved_source_ranges, selected_artifact_source_ranges};

#[cfg(test)]
use super::COHORT_ARTIFACT_LOOKUP_BUILDS;
use crate::workbench::{self, artifact_export::ArtifactGraph};
#[cfg(test)]
use canonical::{ArtifactSourceProjection, canonical_origin};
use l2_workbench::{
    evidence::Node,
    job::{MemoryBudget, MemoryClass, MemoryLease},
};
use std::{
    collections::{BTreeSet, HashSet},
    error::Error,
};

pub(super) struct CohortArtifactContextIndex<'a> {
    cohort: &'a workbench::full_source::CohortAnalysis,
    member_flows_by_id: Vec<(i64, usize)>,
    packet_to_flow: Vec<(u32, usize)>,
    // Index vectors drop before the shared charge
    _memory: Option<MemoryLease>,
}

impl<'a> CohortArtifactContextIndex<'a> {
    pub(super) fn new(
        cohort: &'a workbench::full_source::CohortAnalysis,
        budget: Option<&MemoryBudget>,
    ) -> Result<Self, Box<dyn Error>> {
        #[cfg(test)]
        COHORT_ARTIFACT_LOOKUP_BUILDS.with(|builds| builds.set(builds.get() + 1));

        if cohort.member_flows.is_empty() {
            return Err("cohort analysis has no member flows".into());
        }
        let mut memory = budget
            .map(|budget| budget.try_reserve(MemoryClass::Publication, 0))
            .transpose()?;
        let mut member_flows_by_id = Vec::new();
        for (index, flow) in cohort.member_flows.iter().enumerate() {
            crate::retained_memory::grow_vec_optional(&mut member_flows_by_id, &mut memory, 1)?;
            member_flows_by_id.push((flow.id, index));
        }
        // Original positions break ties so the last entry wins
        member_flows_by_id.sort_unstable();
        let mut packet_to_flow = Vec::new();
        for (index, (packet, _)) in cohort.packet_flow_ids.iter().enumerate() {
            crate::retained_memory::grow_vec_optional(&mut packet_to_flow, &mut memory, 1)?;
            packet_to_flow.push((*packet, index));
        }
        packet_to_flow.sort_unstable();

        Ok(Self {
            cohort,
            member_flows_by_id,
            packet_to_flow,
            _memory: memory,
        })
    }

    fn packet_flow(&self, packet: u64) -> Option<i64> {
        let packet = u32::try_from(packet).ok()?;
        let last = self
            .packet_to_flow
            .partition_point(|(candidate, _)| *candidate <= packet)
            .checked_sub(1)?;
        let (candidate, index) = self.packet_to_flow.get(last)?;
        if *candidate != packet {
            return None;
        }
        self.cohort
            .packet_flow_ids
            .get(*index)
            .map(|(_, flow)| *flow)
    }

    fn member_flow(&self, flow: i64) -> Option<&l2_workbench::store::Flow> {
        let last = self
            .member_flows_by_id
            .partition_point(|(candidate, _)| *candidate <= flow)
            .checked_sub(1)?;
        let (candidate, index) = self.member_flows_by_id.get(last)?;
        if *candidate != flow {
            return None;
        }
        self.cohort.member_flows.get(*index)
    }

    pub(super) fn for_node(
        &self,
        node: &Node,
        case: &dyn ArtifactGraph,
        case_id: Option<&str>,
        case_scope: &serde_json::Value,
    ) -> Result<ArtifactSourceContext, Box<dyn Error>> {
        let mut packet_numbers = BTreeSet::new();
        let mut visited_nodes = HashSet::new();
        collect_node_packets(node, case, &mut visited_nodes, &mut packet_numbers)?;

        let mut complete = true;
        let mut supporting_ids = packet_numbers
            .iter()
            .filter_map(|packet| {
                self.packet_flow(*packet).or_else(|| {
                    complete = false;
                    None
                })
            })
            .collect::<BTreeSet<_>>();
        // Missing packet witnesses cannot safely narrow support to one indexed flow
        if supporting_ids.is_empty() || !complete {
            supporting_ids.extend(self.member_flows_by_id.iter().map(|(flow, _)| *flow));
        }
        // Serialize only flows needed by this artifact instead of caching every JSON copy
        let supporting_flows = supporting_ids
            .iter()
            .filter_map(|flow_id| self.member_flow(*flow_id))
            .map(serde_json::to_value)
            .collect::<Result<Vec<_>, _>>()?;

        if supporting_ids.len() == 1
            && let Some(flow) = supporting_flows.first()
        {
            return Ok(ArtifactSourceContext {
                flow: Some(flow.clone()),
                supporting_flows,
                cohort_scope: None,
                case_id: case_id.map(str::to_owned),
                case_scope: case_scope.clone(),
            });
        }

        Ok(ArtifactSourceContext {
            flow: None,
            supporting_flows,
            cohort_scope: Some(cohort_scope(&self.cohort.member_flows, self.cohort.split)?),
            case_id: case_id.map(str::to_owned),
            case_scope: case_scope.clone(),
        })
    }
}

fn collect_node_packets(
    node: &Node,
    case: &dyn ArtifactGraph,
    visited: &mut HashSet<u64>,
    packets: &mut BTreeSet<u64>,
) -> Result<(), Box<dyn Error>> {
    if !visited.insert(node.id) {
        return Ok(());
    }
    packets.extend(node.ranges.iter().filter_map(|range| range.packet));
    collect_node_references(&node.details, case, visited, packets)
}

fn collect_node_references(
    value: &serde_json::Value,
    case: &dyn ArtifactGraph,
    visited: &mut HashSet<u64>,
    packets: &mut BTreeSet<u64>,
) -> Result<(), Box<dyn Error>> {
    match value {
        serde_json::Value::Object(fields) => {
            for (key, value) in fields {
                if is_node_reference_list(key) {
                    let references = value.as_array().ok_or_else(|| {
                        node_reference_error(
                            key,
                            "expected an array of unsigned node IDs",
                            json_type(value),
                        )
                    })?;
                    for reference in references {
                        collect_referenced_node(key, reference, case, visited, packets)?;
                    }
                } else if is_node_reference(key) {
                    // Multi-input record evidence has no single input node
                    if is_optional_node_reference(key) && value.is_null() {
                        continue;
                    }
                    collect_referenced_node(key, value, case, visited, packets)?;
                } else {
                    collect_node_references(value, case, visited, packets)?;
                }
            }
        }
        serde_json::Value::Array(values) => {
            for value in values {
                collect_node_references(value, case, visited, packets)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn collect_referenced_node(
    key: &str,
    value: &serde_json::Value,
    case: &dyn ArtifactGraph,
    visited: &mut HashSet<u64>,
    packets: &mut BTreeSet<u64>,
) -> Result<(), Box<dyn Error>> {
    let node_id = value.as_u64().ok_or_else(|| {
        node_reference_error(key, "expected an unsigned node ID", json_type(value))
    })?;
    let referenced = case
        .resolve(node_id)?
        .ok_or_else(|| missing_node_reference_error(key, json_type(value)))?;
    collect_node_packets(&referenced, case, visited, packets)
}

fn node_reference_error(key: &str, expected: &str, value_type: &str) -> String {
    format!("artifact node reference `{key}` has JSON type `{value_type}`; {expected}")
}

fn missing_node_reference_error(key: &str, value_type: &str) -> String {
    format!(
        "artifact node reference `{key}` has JSON type `{value_type}`; referenced Case node is missing"
    )
}

const fn json_type(value: &serde_json::Value) -> &'static str {
    match value {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

pub(super) fn cohort_scope(
    members: &[l2_workbench::store::Flow],
    split: bool,
) -> Result<serde_json::Value, Box<dyn Error>> {
    let first = members
        .first()
        .ok_or("cohort analysis has no member flows")?;
    let mut addresses = [first.endpoint_a.to_string(), first.endpoint_b.to_string()];
    addresses.sort();
    Ok(serde_json::json!({
        "source_id": first.source_id,
        "scope": first.scope,
        "unordered_ip_pair": addresses,
        "split": split,
    }))
}

#[derive(Clone)]
pub(super) struct ArtifactSourceContext {
    pub(super) flow: Option<serde_json::Value>,
    pub(super) supporting_flows: Vec<serde_json::Value>,
    pub(super) cohort_scope: Option<serde_json::Value>,
    pub(super) case_id: Option<String>,
    pub(super) case_scope: serde_json::Value,
}

fn is_node_reference(key: &str) -> bool {
    key == "node_id" || key.ends_with("_node") || key.ends_with("_node_id")
}

fn is_node_reference_list(key: &str) -> bool {
    key == "node_ids" || key.ends_with("_node_ids")
}

fn is_optional_node_reference(key: &str) -> bool {
    key == "input_node"
}
