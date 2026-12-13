use super::{Case, Edge, EvidenceError, EvidenceStatus, SourceRange};

fn make_edge(from: u64, to: u64, relation: &str, status: EvidenceStatus, reason: &str) -> Edge {
    Edge {
        from,
        to,
        relation: relation.to_owned(),
        status,
        reason: reason.to_owned(),
    }
}

#[test]
fn edge_index_tracks_large_relation_sets_and_statuses() -> Result<(), EvidenceError> {
    let mut case = Case::new();
    let from = case.add_bytes_node("index_test", b"from", Vec::new(), serde_json::json!({}))?;
    let to = case.add_bytes_node("index_test", b"to", Vec::new(), serde_json::json!({}))?;
    for value in 0..65_536 {
        case.add_edge(make_edge(
            from,
            to,
            &format!("relation-{value}"),
            EvidenceStatus::Observed,
            "large relation index",
        ))?;
    }
    case.add_edge(make_edge(
        from,
        to,
        "relation-65535",
        EvidenceStatus::Hypothesis,
        "status is part of the relation identity",
    ))?;
    assert_eq!(case.edge_index.len(), 2 * 65_537);
    assert!(case.has_edge(from, to, "relation-65535", EvidenceStatus::Observed));
    assert!(case.has_edge(from, to, "relation-65535", EvidenceStatus::Hypothesis));
    assert!(!case.has_edge(
        from,
        to,
        "relation-65535",
        EvidenceStatus::ConstraintSatisfied
    ));
    Ok(())
}

#[test]
fn exact_and_coarse_edge_lookups_resolve_hash_collisions() -> Result<(), EvidenceError> {
    let mut exact = Case::new();
    let from = exact.add_node("from", None, Vec::new(), serde_json::json!({}))?;
    let to = exact.add_node("to", None, Vec::new(), serde_json::json!({}))?;
    let first = make_edge(
        from,
        to,
        "supports",
        EvidenceStatus::Observed,
        "first reason",
    );
    let second = make_edge(
        from,
        to,
        "supports",
        EvidenceStatus::Observed,
        "different reason",
    );
    exact.add_edge(first.clone())?;
    exact.add_edge(second)?;
    // Put a different edge at the hash head to exercise collision resolution
    let key = super::edge_index_key(&exact.edge_hash, &first, true);
    exact.edge_index.insert(key, 1);
    exact
        .edge_links
        .get_mut(1)
        .ok_or(EvidenceError::InvalidJson)?
        .exact = 1;
    assert!(exact.contains_exact_edge(
        from,
        to,
        "supports",
        EvidenceStatus::Observed,
        "first reason"
    ));
    assert!(!exact.contains_exact_edge(from, to, "supports", EvidenceStatus::Observed, "missing"));

    let mut coarse = Case::new();
    let from = coarse.add_node("from", None, Vec::new(), serde_json::json!({}))?;
    let to = coarse.add_node("to", None, Vec::new(), serde_json::json!({}))?;
    let first = make_edge(
        from,
        to,
        "parsed_as",
        EvidenceStatus::Observed,
        "first relation",
    );
    let second = make_edge(
        from,
        to,
        "contains_member",
        EvidenceStatus::Observed,
        "first relation",
    );
    coarse.add_edge(first.clone())?;
    coarse.add_edge(second)?;
    // Put a different relation at the collision-chain head
    let key = super::edge_index_key(&coarse.edge_hash, &first, false);
    coarse.edge_index.insert(key, 1);
    coarse
        .edge_links
        .get_mut(1)
        .ok_or(EvidenceError::InvalidJson)?
        .coarse = 0;
    assert!(!coarse.has_edge(from, to, "parsed_as", EvidenceStatus::Observed));
    coarse
        .edge_links
        .get_mut(1)
        .ok_or(EvidenceError::InvalidJson)?
        .coarse = 1;
    assert!(coarse.has_edge(from, to, "parsed_as", EvidenceStatus::Observed));
    Ok(())
}

fn assert_fatal_inconsistent(
    case: &Case,
    field: &'static str,
) -> Result<(), Box<dyn std::error::Error>> {
    let error = case
        .validate()
        .err()
        .ok_or_else(|| std::io::Error::other("the cached total was accepted"))?;
    assert_eq!(error, EvidenceError::InconsistentResourceCount { field });
    assert_eq!(crate::recovery::classify_case_evidence_quota(&error), None);
    Ok(())
}

#[test]
fn inconsistent_cached_totals_are_fatal_not_quota_omissions()
-> Result<(), Box<dyn std::error::Error>> {
    let mut blobs = Case::new();
    blobs.add_bytes_node("sample", b"blob", Vec::new(), serde_json::json!({}))?;
    blobs.blob_bytes += 1;
    assert_fatal_inconsistent(&blobs, "blob bytes")?;

    let mut ranges = Case::new();
    let source = ranges.add_source("sample.bin", "file", 4, &crate::sha256(b"data"), None)?;
    ranges.add_node(
        "sample",
        None,
        vec![SourceRange {
            source,
            packet: None,
            offset: 0,
            length: 1,
        }],
        serde_json::json!({}),
    )?;
    ranges.range_count += 1;
    assert_fatal_inconsistent(&ranges, "source ranges")
}
