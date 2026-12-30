//! Query views share one selector and retain the saved explanation beside each match

mod model;
mod packets;
mod presentation;

use super::{try_admit_json_bytes, visit};
use crate::arguments::OutputFormat;
use l2_workbench::{
    evidence::{Case, Edge, MAX_LIMITATIONS, RetainedEdge, Source},
    query::{Selector, select},
};
use model::{QueryReport, ScopedMatch};
use std::{
    collections::{BTreeSet, HashMap},
    error::Error,
    io::Write,
    path::Path,
};

#[derive(Default)]
struct Collection {
    sources: Vec<Source>,
    matched_nodes: usize,
    matches: Vec<ScopedMatch>,
    bytes: usize,
    case_limitations: BTreeSet<String>,
    omitted_limitation_occurrences: usize,
}

pub(super) fn run(
    path: &Path,
    filters: &[String],
    maximum: usize,
    max_report_bytes: usize,
    format: OutputFormat,
    output: &mut impl Write,
) -> Result<bool, Box<dyn Error>> {
    let values: Vec<_> = filters.iter().map(String::as_str).collect();
    let selector = Selector::parse(&values)?;
    let mut collection = Collection::default();
    let inventory = visit::cases(path, |case, page| {
        collection.observe(case, &page, &selector, maximum, max_report_bytes)
    })?;
    let omitted_matches = collection.matched_nodes - collection.matches.len();
    let complete = inventory.collection_complete
        && omitted_matches == 0
        && collection.omitted_limitation_occurrences == 0;
    let report = QueryReport {
        inventory,
        sources: collection.sources,
        filters,
        matched_nodes: collection.matched_nodes,
        omitted_matches,
        complete,
        matches: collection.matches,
        case_limitations: collection.case_limitations,
        omitted_limitation_occurrences: collection.omitted_limitation_occurrences,
        limitations: vec![
            "Selectors describe retained evidence; omissions and unsupported protocols prevent claims of absence",
            "Bundle node IDs and relation endpoints are local to their page; context-only packet matches are excluded",
            "Graph integrity and page hashes are checked here; exact capture bytes require independent source validation",
            "Packet filters identify supporting records in the named source, including context; open the original matching capture, not a renumbered subset",
            "Relation statuses describe individual saved edges, not a verified interpretation of the whole node",
            "Auxiliary VLAN, interface, section, and clock values are capture parser metadata and require source validation",
        ],
    };
    match format {
        OutputFormat::Json => serde_json::to_writer(output, &report)?,
        OutputFormat::Text => presentation::text(&report, output)?,
        OutputFormat::Html => presentation::html(&report, output)?,
    }
    Ok(complete)
}

impl Collection {
    fn observe(
        &mut self,
        case: &Case,
        page: &visit::PageContext<'_>,
        selector: &Selector,
        maximum: usize,
        max_report_bytes: usize,
    ) -> Result<(), Box<dyn Error>> {
        for source in case.sources() {
            if !self.sources.iter().any(|saved| saved.id == source.id) {
                self.sources.push(source.clone());
            }
        }
        for limitation in case.limitations() {
            if self.case_limitations.len() < MAX_LIMITATIONS
                || self.case_limitations.contains(limitation)
            {
                self.case_limitations.insert(limitation.clone());
            } else {
                self.omitted_limitation_occurrences += 1;
            }
        }
        let mut selected = select(case, selector)?;
        if let Some((first, last)) = page.primary {
            let primary = u64::from(first)..=u64::from(last);
            selected.retain(|evidence| {
                evidence.packet_numbers.is_empty()
                    || evidence
                        .packet_numbers
                        .iter()
                        .any(|number| primary.contains(number))
            });
        }
        self.matched_nodes += selected.len();
        let remaining = max_report_bytes - self.bytes;
        if selected.is_empty() || self.matches.len() == maximum || remaining < 2 {
            return Ok(());
        }

        // Measure links without copying them. A large omitted match must not
        // consume the space or count available for later, smaller matches
        let mut costs: HashMap<_, _> = selected.iter().map(|item| (item.node_id, 0)).collect();
        measure_relations(case, &mut costs, remaining)?;
        let mut admitted = HashMap::new();
        for evidence in selected {
            let remaining = max_report_bytes - self.bytes;
            if self.matches.len() == maximum || remaining < 2 {
                break;
            }
            let relation_bytes = costs
                .get(&evidence.node_id)
                .ok_or("missing relation cost")?;
            let Some(allowance) = remaining.checked_sub(*relation_bytes) else {
                continue;
            };
            let node = case
                .node(evidence.node_id)
                .ok_or("query selected a missing saved node")?;
            let result = ScopedMatch {
                page: page.path.map(str::to_owned),
                blob: node.blob.clone(),
                details: node.details.clone(),
                relations: Vec::new(),
                packet_filters: packets::filters(&evidence.source_ranges),
                evidence,
            };
            if let Some(written) = try_admit_json_bytes(&result, allowance, "query match")? {
                self.bytes += written + relation_bytes;
                if *relation_bytes > 0 {
                    admitted.insert(node.id, self.matches.len());
                }
                self.matches.push(result);
            }
        }
        if !admitted.is_empty() {
            retain_relations(case, &admitted, &mut self.matches)?;
        }
        Ok(())
    }
}

fn endpoints(edge: &RetainedEdge) -> impl Iterator<Item = u64> {
    std::iter::once(edge.from).chain((edge.from != edge.to).then_some(edge.to))
}

fn measure_relations(
    case: &Case,
    costs: &mut HashMap<u64, usize>,
    maximum: usize,
) -> Result<(), Box<dyn Error>> {
    for page in case.edge_pages(0, None) {
        for edge in page?.iter() {
            let mut measured = None;
            for id in endpoints(edge) {
                let Some(cost) = costs.get_mut(&id).filter(|cost| **cost < maximum) else {
                    continue;
                };
                // The empty array brackets are already charged by ScopedMatch
                let size = if let Some(size) = measured {
                    size
                } else {
                    let size =
                        try_admit_json_bytes(edge, maximum, "query relation")?.unwrap_or(maximum);
                    measured = Some(size);
                    size
                };
                *cost = cost
                    .saturating_add(usize::from(*cost != 0))
                    .saturating_add(size);
            }
        }
    }
    Ok(())
}

fn retain_relations(
    case: &Case,
    admitted: &HashMap<u64, usize>,
    matches: &mut [ScopedMatch],
) -> Result<(), Box<dyn Error>> {
    for page in case.edge_pages(0, None) {
        for edge in page?.iter() {
            for id in endpoints(edge) {
                if let Some(&index) = admitted.get(&id) {
                    matches
                        .get_mut(index)
                        .ok_or("missing admitted match")?
                        .relations
                        .push(Edge::from(edge));
                }
            }
        }
    }
    Ok(())
}
