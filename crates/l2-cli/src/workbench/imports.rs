use super::{input, label, load, read_regular_exact};
use l2_workbench::evidence::{Case, Edge, EvidenceStatus, ImportScanMode, ImportScanOptions};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    io::Write,
    path::Path,
};

const LINK_TYPE_ETHERNET: u64 = 1;

pub(super) struct Options<'a> {
    kind: &'a str,
    scan_mode: &'a str,
    max_scan_bytes: usize,
    max_findings: usize,
    max_input_bytes: Option<usize>,
}

impl<'a> Options<'a> {
    pub(super) const fn new(
        kind: &'a str,
        scan_mode: &'a str,
        max_scan_bytes: usize,
        max_findings: usize,
        max_input_bytes: Option<usize>,
    ) -> Self {
        Self {
            kind,
            scan_mode,
            max_scan_bytes,
            max_findings,
            max_input_bytes,
        }
    }
}

pub(super) fn run(
    case: &Path,
    path: &Path,
    options: &Options<'_>,
    output: &mut impl Write,
) -> Result<bool, Box<dyn Error>> {
    let mut case = load(case)?;
    add(&mut case, path, options)?;
    case.write_json(output)?;
    Ok(case.collection_complete())
}

fn add(case: &mut Case, path: &Path, options: &Options<'_>) -> Result<(), Box<dyn Error>> {
    let bytes = read_regular_exact(
        input::regular(path)?,
        options.max_input_bytes,
        "import source",
    )?;
    let mode = match options.scan_mode {
        "none" => ImportScanMode::None,
        "literal-signature" => ImportScanMode::LiteralsAndSignatures,
        _ => return Err("import scan mode must be none or literal-signature".into()),
    };
    let scan = case.scan_import_with_options(
        label(path, "import"),
        options.kind,
        &bytes,
        ImportScanOptions {
            mode,
            max_scan_bytes: options.max_scan_bytes,
            max_findings: options.max_findings,
        },
    )?;
    case.add_limitation("Imported file bytes do not establish code execution, key use, ownership, or causal network behavior")?;
    link_import_relationships(case, scan.source_node_id, scan.node_ids.iter().copied())
}

fn link_import_relationships(
    case: &mut Case,
    source_node: u64,
    imported_nodes: impl Iterator<Item = u64>,
) -> Result<(), Box<dyn Error>> {
    let imported_ids: BTreeSet<_> = imported_nodes.collect();
    let mut signature_nodes = Vec::new();
    let mut ip_literal_nodes = Vec::new();
    for node in case
        .nodes()
        .iter()
        .filter(|node| imported_ids.contains(&node.id))
    {
        if node.kind == "file_signature_match" {
            signature_nodes.push(node.id);
        } else if matches!(node.kind.as_str(), "ipv4_literal" | "ipv6_literal")
            && let Some(value) = node
                .details
                .get("parsed")
                .and_then(serde_json::Value::as_str)
        {
            ip_literal_nodes.push((node.id, value));
        }
    }
    let mut pairs = BTreeSet::new();
    let available = l2_workbench::evidence::MAX_EDGES - case.edges().len();
    // Preserve direct object provenance before adding optional cross-source correlations
    let retained_signature_nodes = signature_nodes.len().min(available);
    let signature_relationships_omitted = retained_signature_nodes != signature_nodes.len();
    let address_capacity = available.saturating_sub(retained_signature_nodes);
    let mut address_relationships_omitted = false;
    // Skip decoding every packet in the case when no imported IP literals exist;
    // still check when address_capacity == 0 so omitted cross-source matches are recorded
    if !ip_literal_nodes.is_empty() {
        let addresses = packet_addresses(case);
        for (node_id, value) in ip_literal_nodes {
            if let Some(matches) = addresses.get(value) {
                for target in matches {
                    let pair = (node_id, *target);
                    // Source and destination fields can name the same packet and address
                    if pairs.contains(&pair) {
                        continue;
                    }
                    if pairs.len() == address_capacity {
                        address_relationships_omitted = true;
                        break;
                    }
                    pairs.insert(pair);
                }
            }
            if address_relationships_omitted {
                break;
            }
        }
    }
    for target in signature_nodes.into_iter().take(retained_signature_nodes) {
        case.add_edge(Edge {
            from: source_node,
            to: target,
            relation: "contains_signature".to_owned(),
            status: EvidenceStatus::Observed,
            reason: l2_workbench::artifact::FILE_SIGNATURE_RELATION_REASON.to_owned(),
        })?;
    }
    for (from, to) in pairs {
        case.add_edge(Edge { from,to,relation:"same_address_value".to_owned(),status:EvidenceStatus::Observed,
            reason:"A parsed file address equals an IP address decoded from retained packet bytes under the declared Ethernet link type; ownership and causality are unresolved".to_owned() })?;
    }
    if signature_relationships_omitted {
        case.add_limitation(
            "Some imported file-signature relationships were omitted after the relationship budget",
        )?;
    }
    if address_relationships_omitted {
        case.add_limitation(
            "Some cross-source address relationships were omitted after the relationship budget",
        )?;
    }
    Ok(())
}

fn packet_addresses(case: &Case) -> BTreeMap<String, Vec<u64>> {
    let mut addresses: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for node in case.nodes().iter().filter(|node| node.kind == "packet") {
        if node
            .details
            .get("link_type")
            .and_then(serde_json::Value::as_u64)
            != Some(LINK_TYPE_ETHERNET)
        {
            continue;
        }
        let Some(bytes) = node
            .blob
            .as_deref()
            .and_then(|blob_id| case.blob(blob_id))
            .map(|blob| blob.bytes.as_slice())
        else {
            continue;
        };
        let Ok(frame) = l2_core::decode(bytes) else {
            continue;
        };
        let Some(header) = l2_discovery::ip_header(&frame) else {
            continue;
        };
        for address in [header.source, header.destination] {
            addresses
                .entry(address.to_string())
                .or_default()
                .push(node.id);
        }
    }
    addresses
}

#[cfg(test)]
mod tests {
    use super::{LINK_TYPE_ETHERNET, link_import_relationships};
    use l2_workbench::evidence::{Case, Edge, EvidenceStatus, MAX_EDGES};
    use serde_json::json;

    #[test]
    fn zero_address_capacity_records_omitted_cross_source_address_limitation()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut case = Case::new();
        // Minimal Ethernet + IPv4 header carrying 192.0.2.1 -> 198.51.100.2
        let frame: [u8; 34] = [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x00, 0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0,
            0, 192, 0, 2, 1, 198, 51, 100, 2,
        ];
        let packet_node = case.add_bytes_node(
            "packet",
            &frame,
            Vec::new(),
            json!({ "link_type": LINK_TYPE_ETHERNET }),
        )?;
        let source_node = case.add_node("imported_file", None, Vec::new(), json!({}))?;
        let ip_node = case.add_node(
            "ipv4_literal",
            None,
            Vec::new(),
            json!({ "parsed": "192.0.2.1" }),
        )?;

        // Exhaust the edge budget before linking so address_capacity == 0
        for _ in 0..MAX_EDGES {
            case.add_edge(Edge {
                from: source_node,
                to: packet_node,
                relation: "filler".to_owned(),
                status: EvidenceStatus::Observed,
                reason: "fill edge budget".to_owned(),
            })?;
        }

        link_import_relationships(&mut case, source_node, std::iter::once(ip_node))?;
        assert!(case.limitations().iter().any(|item| {
            item == "Some cross-source address relationships were omitted after the relationship budget"
        }));
        Ok(())
    }
}
