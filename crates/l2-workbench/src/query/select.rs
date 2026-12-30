use super::{
    Selector,
    packet::{PacketFacts, packet_facts},
};
use crate::evidence::{Case, EvidenceStatus, Node, SourceRange};
use serde::Serialize;
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    io,
};

/// Evidence source for a VLAN filter match
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VlanEvidenceSource {
    /// VLAN tag decoded directly from retained Ethernet bytes
    InBandBytes,
    /// VLAN value copied from capture-parser auxiliary metadata
    CaptureParserMetadata,
}

/// One packet's evidence for a selected VLAN ID
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
pub struct VlanEvidence {
    /// Original one-based packet record number
    pub packet_number: u64,
    /// Selected VLAN identifier
    pub vlan_id: u16,
    /// Exact fact source used for this VLAN value
    pub source: VlanEvidenceSource,
}

/// One node selected by the filters and its directly supporting packet numbers
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct QueryMatch {
    /// Stable evidence node identifier
    pub node_id: u64,
    /// Exact stored node kind
    pub kind: String,
    /// Packet record numbers that matched the packet-specific filters
    pub packet_numbers: Vec<u64>,
    /// Source locations copied from the selected node
    pub source_ranges: Vec<SourceRange>,
    /// Statuses on directly connected graph edges
    pub statuses: Vec<EvidenceStatus>,
    /// Exact byte or parser-metadata facts supporting a VLAN filter
    pub vlan_evidence: Vec<VlanEvidence>,
}

/// Select evidence using explicit node, packet, and graph-edge filters
///
/// # Errors
/// Returns the underlying read error if a relationship page cannot be read
pub fn select(case: &Case, selector: &Selector) -> io::Result<Vec<QueryMatch>> {
    let facts = packet_facts(case)?;
    let packets = PacketIndex::new(&facts, selector);
    let mut support = edge_support(case, selector, &packets)?;
    Ok(case
        .nodes()
        .iter()
        .filter_map(|node| select_node(node, selector, &packets, support.remove(&node.id)?))
        .collect())
}

#[derive(Clone, Copy)]
enum CompiledProtocol<'a> {
    Name(&'a str),
    Number(u8),
}

impl<'a> CompiledProtocol<'a> {
    fn parse(protocol: &'a str) -> Self {
        protocol
            .parse::<u8>()
            .map_or(Self::Name(protocol), Self::Number)
    }

    fn matches(self, facts: &PacketFacts) -> bool {
        match self {
            Self::Name(name) => facts.protocol == Some(name),
            Self::Number(number) => facts.protocol_number == Some(number),
        }
    }
}

struct PacketIndex<'a> {
    nodes: HashMap<u64, &'a PacketFacts>,
    references: HashMap<(&'a str, u64), Vec<&'a PacketFacts>>,
}

impl<'a> PacketIndex<'a> {
    fn new(facts: &'a [PacketFacts], selector: &Selector) -> Self {
        let protocol = selector.protocol.as_deref().map(CompiledProtocol::parse);
        let mut nodes = HashMap::new();
        let mut references: HashMap<_, Vec<_>> = HashMap::new();
        // Evaluate filters once per packet, regardless of its graph fan-out
        for fact in facts
            .iter()
            .filter(|fact| packet_matches(fact, selector, protocol))
        {
            nodes.insert(fact.node_id, fact);
            if let Some(source) = fact.source_id.as_deref() {
                references
                    .entry((source, fact.packet_number))
                    .or_default()
                    .push(fact);
            }
        }
        Self { nodes, references }
    }

    fn supporting_nodes(&self, node: &Node, mut candidates: BTreeSet<u64>) -> BTreeSet<u64> {
        // A packet is selected using its own bytes, never a neighboring packet's facts
        if node.kind == "packet" {
            return BTreeSet::from([node.id]);
        }
        for range in &node.ranges {
            if let Some(packet) = range.packet
                && let Some(facts) = self.references.get(&(range.source.as_str(), packet))
            {
                candidates.extend(facts.iter().map(|fact| fact.node_id));
            }
        }
        candidates
    }
}

#[derive(Default)]
struct Support {
    packets: BTreeSet<u64>,
    statuses: Vec<EvidenceStatus>,
}

fn edge_support(
    case: &Case,
    selector: &Selector,
    packets: &PacketIndex<'_>,
) -> io::Result<HashMap<u64, Support>> {
    let mut support: HashMap<_, _> = case
        .nodes()
        .iter()
        .filter(|node| selector.kind.as_ref().is_none_or(|kind| kind == &node.kind))
        .map(|node| (node.id, Support::default()))
        .collect();
    // Only direct packet links and explicit ranges support a match. Repeated
    // edges must preserve status order without retaining each relationship
    for page in case.edge_pages(0, None) {
        for edge in page?.iter() {
            for (id, other) in [(edge.from, edge.to), (edge.to, edge.from)] {
                if let Some(row) = support.get_mut(&id) {
                    push_status(&mut row.statuses, edge.status);
                    if packets.nodes.contains_key(&other)
                        && case.node(id).is_some_and(|node| node.kind != "packet")
                    {
                        row.packets.insert(other);
                    }
                }
            }
        }
    }
    Ok(support)
}

fn select_node(
    node: &Node,
    selector: &Selector,
    packets: &PacketIndex<'_>,
    support: Support,
) -> Option<QueryMatch> {
    let Support {
        packets: linked,
        statuses,
    } = support;
    // A status selects a saved relation, independently of which supporting packet matched
    if selector
        .status
        .is_some_and(|wanted| !statuses.contains(&wanted))
    {
        return None;
    }
    let mut matched_packets = BTreeSet::new();
    let mut packet_ranges = Vec::new();
    let mut seen_packet_ranges = HashSet::new();
    let mut vlan_evidence = Vec::new();
    let mut seen_vlan = HashSet::new();
    for id in packets.supporting_nodes(node, linked) {
        if let Some(facts) = packets.nodes.get(&id) {
            matched_packets.insert(facts.packet_number);
            extend_range_refs(&mut packet_ranges, &mut seen_packet_ranges, &facts.ranges);
            record_vlan_evidence(&mut vlan_evidence, &mut seen_vlan, facts, selector);
        }
    }
    if selector.has_network_filter() && matched_packets.is_empty() {
        return None;
    }
    let mut source_ranges = node.ranges.clone();
    let mut seen_source_ranges: HashSet<_> = node.ranges.iter().map(range_key).collect();
    for range in packet_ranges {
        if seen_source_ranges.insert(range_key(range)) {
            source_ranges.push(range.clone());
        }
    }
    Some(QueryMatch {
        node_id: node.id,
        kind: node.kind.clone(),
        packet_numbers: matched_packets.into_iter().collect(),
        source_ranges,
        statuses,
        vlan_evidence,
    })
}

fn record_vlan_evidence(
    evidence: &mut Vec<VlanEvidence>,
    seen: &mut HashSet<VlanEvidence>,
    facts: &PacketFacts,
    selector: &Selector,
) {
    let Some(vlan_id) = selector.vlan else {
        return;
    };
    if facts.vlan_ids.contains(&vlan_id) {
        let fact = VlanEvidence {
            packet_number: facts.packet_number,
            vlan_id,
            source: VlanEvidenceSource::InBandBytes,
        };
        if seen.insert(fact) {
            evidence.push(fact);
        }
    }
    if facts.auxiliary_vlan_id == Some(vlan_id) {
        let fact = VlanEvidence {
            packet_number: facts.packet_number,
            vlan_id,
            source: VlanEvidenceSource::CaptureParserMetadata,
        };
        if seen.insert(fact) {
            evidence.push(fact);
        }
    }
}

const fn range_key(range: &SourceRange) -> (&str, Option<u64>, u64, u64) {
    (
        range.source.as_str(),
        range.packet,
        range.offset,
        range.length,
    )
}

fn extend_range_refs<'a>(
    target: &mut Vec<&'a SourceRange>,
    seen: &mut HashSet<(&'a str, Option<u64>, u64, u64)>,
    source: &'a [SourceRange],
) {
    for range in source {
        if seen.insert(range_key(range)) {
            target.push(range);
        }
    }
}

fn push_status(statuses: &mut Vec<EvidenceStatus>, status: EvidenceStatus) {
    if !statuses.contains(&status) {
        statuses.push(status);
    }
}

fn packet_matches(
    facts: &PacketFacts,
    selector: &Selector,
    protocol: Option<CompiledProtocol<'_>>,
) -> bool {
    if selector
        .packet_range
        .is_some_and(|range| facts.packet_number < range.first || facts.packet_number > range.last)
    {
        return false;
    }
    if selector.time_range.is_some_and(|range| {
        facts
            .epoch_second()
            .is_none_or(|second| second < range.first || second > range.last)
    }) {
        return false;
    }
    if selector.ip.is_some_and(|network| {
        let matched = match selector.ip_direction {
            super::IpDirection::Either => {
                facts.source_ip.is_some_and(|ip| network.contains(ip))
                    || facts.destination_ip.is_some_and(|ip| network.contains(ip))
            }
            super::IpDirection::Source => facts.source_ip.is_some_and(|ip| network.contains(ip)),
            super::IpDirection::Destination => {
                facts.destination_ip.is_some_and(|ip| network.contains(ip))
            }
        };
        !matched
    }) {
        return false;
    }
    if selector
        .source_ip
        .is_some_and(|network| !facts.source_ip.is_some_and(|ip| network.contains(ip)))
        || selector
            .destination_ip
            .is_some_and(|network| !facts.destination_ip.is_some_and(|ip| network.contains(ip)))
    {
        return false;
    }
    if protocol.is_some_and(|compiled| !compiled.matches(facts)) {
        return false;
    }
    if selector
        .fields
        .iter()
        .any(|field| !facts.matches_field(&field.name, &field.value))
    {
        return false;
    }
    if selector
        .source_port
        .is_some_and(|port| facts.source_port != Some(port))
        || selector
            .destination_port
            .is_some_and(|port| facts.destination_port != Some(port))
        || selector.port.is_some_and(|port| {
            facts.source_port != Some(port) && facts.destination_port != Some(port)
        })
    {
        return false;
    }
    if selector.interface.is_some_and(|scope| {
        facts.section != Some(scope.section) || facts.interface != Some(scope.index)
    }) || selector.vlan.is_some_and(|vlan| {
        !facts.vlan_ids.contains(&vlan) && facts.auxiliary_vlan_id != Some(vlan)
    }) {
        return false;
    }
    true
}
