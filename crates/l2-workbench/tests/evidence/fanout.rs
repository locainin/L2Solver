use super::{TestResult, bytes_node, edge, encode_snapshot, node};
use l2_workbench::{
    evidence::{
        Case, CaseSnapshotLimits, EvidenceError,
        EvidenceStatus::{Observed, Unresolved},
        MAX_EDGES, PUBLISHED_EVIDENCE_ENCODING_VERSION, PublishedEvidenceLimits,
        decode_published_evidence, write_published_case,
    },
    job::MemoryBudget,
    query::{Selector, select},
};
use serde_json::Value;

pub(super) const BASE: usize = 103_898;
pub(super) const INPUTS: u64 = 16_384;
pub(super) const LINKS: [(&str, &str); 2] = [
    (
        "record_discovery_input",
        "the report analyzes these materialized inputs",
    ),
    ("recovery_result", "origin of this recovery result"),
];

#[test]
fn dense_report_keeps_every_origin_across_storage_and_rollback() -> TestResult {
    let mut case = Case::new();
    for origin in 1..=INPUTS {
        assert_eq!(
            bytes_node(&mut case, "frame", b"repeated", Value::Null)?,
            origin
        );
    }
    for _ in 0..BASE {
        case.add_edge(edge(1, 2, "existing", Observed, "retained occurrence"))?;
    }
    let prefix = case.checkpoint_prefix()?;
    let report = case.transaction(|case| {
        let report = node(case, "report", Value::Null)?;
        for (relation, reason) in LINKS {
            for origin in 1..=INPUTS {
                case.add_edge(edge(report, origin, relation, Unresolved, reason))?;
            }
        }
        Ok::<_, EvidenceError>(report)
    })?;
    assert!(case.edge_count() > MAX_EDGES);
    assert_eq!(case.edge_slots(), BASE + 2048);
    assert!(prefix.matches(&case)?);
    assert_family_rollback(&mut case, report)?;
    let limits = CaseSnapshotLimits::new(64 << 20, 64 << 20);
    let (graph, pack) = encode_snapshot(&case, limits)?;
    let (loaded, _) = Case::from_snapshot(graph.as_slice(), pack.as_slice(), limits)?;
    assert_eq!(loaded, case);
    assert_eq!(loaded.edge_slots(), case.edge_slots());
    let json = String::from_utf8(case.to_json()?)?;
    assert_eq!(Case::from_json(json.as_bytes())?, case);
    let legacy = json
        .replace(r#""edges":{"grouped":["#, r#""edges":["#)
        .replace(r#"]},"limitations":"#, r#"],"limitations":"#);
    assert!(Case::from_json(legacy.as_bytes()).is_err());
    assert_report_links(&loaded, report)?;
    assert_publication(&case)
}

fn assert_family_rollback(case: &mut Case, report: u64) -> TestResult {
    let dense = case.checkpoint_prefix()?;
    let failed = case.transaction(|case| {
        let family = node(case, "family", Value::Null)?;
        for origin in [51, 1, 50, 3, 2, 0] {
            case.add_edge(edge(family, origin, LINKS[0].0, Unresolved, LINKS[0].1))?;
        }
        Ok::<_, EvidenceError>(())
    });
    assert!(matches!(
        failed,
        Err(EvidenceError::MissingReference { .. })
    ));
    assert_eq!(case.nodes().len(), usize::try_from(report)?);
    assert!(!case.has_edge(report + 1, 51, LINKS[0].0, Unresolved)?);
    assert_eq!(case.edge_count(), BASE + 2 * usize::try_from(INPUTS)?);
    let family = node(case, "family", Value::Null)?;
    for origin in [9, 5, 12, 6, 3] {
        case.add_edge(edge(family, origin, LINKS[0].0, Unresolved, LINKS[0].1))?;
    }
    assert!(dense.matches(case)?);
    assert!(!case.has_edge(family, 1, LINKS[0].0, Unresolved)?);
    assert!(case.has_edge(family, 3, LINKS[0].0, Unresolved)?);
    Ok(())
}

fn assert_report_links(loaded: &Case, report: u64) -> TestResult {
    // Frame nodes have only incoming report links with this status
    let origins = select(
        loaded,
        &Selector {
            kind: Some("frame".to_owned()),
            status: Some(Unresolved),
            ..Selector::default()
        },
    )?;
    assert!(origins.iter().map(|item| item.node_id).eq(1..=INPUTS));
    let all_edges = loaded.edges()?;
    let mut edges = all_edges.iter().skip(BASE);
    for (relation, reason) in LINKS {
        for origin in 1..=INPUTS {
            let link = edges.next().ok_or("missing origin")?;
            assert_eq!(
                (link.from, link.to, link.status),
                (report, origin, Unresolved)
            );
            assert_eq!((&*link.relation, &*link.reason), (relation, reason));
            assert!(loaded.contains_exact_edge(report, origin, relation, Unresolved, reason)?);
            assert!(loaded.has_edge(report, origin, relation, Unresolved)?);
            assert!(!loaded.has_edge(origin, report, relation, Unresolved)?);
        }
    }
    assert_eq!(
        edges.map(|item| item.to).collect::<Vec<_>>(),
        [9, 5, 12, 6, 3]
    );
    Ok(())
}

fn assert_publication(case: &Case) -> TestResult {
    let mut encoded = Vec::new();
    write_published_case(case, &Value::Null, 1, &mut encoded, None)?;
    let bounds = PublishedEvidenceLimits::new(64 << 20, 1 << 20);
    decode_published_evidence(
        PUBLISHED_EVIDENCE_ENCODING_VERSION,
        encoded.as_slice(),
        std::io::sink(),
        bounds,
    )?;
    Ok(())
}

#[test]
fn shuffled_fanout_has_bounded_charges_and_rewinds_mid_group() -> TestResult {
    let budget = MemoryBudget::new(4 << 20);
    let mut case = Case::with_memory_budget(&budget)?;
    for _ in 0..4096 {
        node(&mut case, "input", Value::Null)?;
    }
    let before = budget.snapshot()?.used_bytes;
    let (relation, reason) = LINKS[0];
    // An odd stride permutes all 4096 IDs without relying on sorted origins
    for i in 0..4096 {
        case.add_edge(edge(1, (i * 1031) % 4096 + 1, relation, Unresolved, reason))?;
    }
    let delta = budget.snapshot()?.used_bytes - before;
    assert!(delta < 4096 * 80, "fanout charge {delta}");
    case.add_edge(edge(1, 4, relation, Unresolved, "new subset"))?;
    let saved = case.edge_slots();
    let failed = case.transaction(|case| {
        case.add_edge(edge(1, 99, relation, Unresolved, "new subset"))?;
        case.add_edge(edge(1, 20, relation, Unresolved, "new subset"))?;
        Err::<(), _>(EvidenceError::InvalidJson)
    });
    assert!(failed.is_err());
    assert_eq!(case.edge_slots(), saved);
    assert!(case.contains_exact_edge(1, 4, relation, Unresolved, "new subset")?);
    assert!(!case.contains_exact_edge(1, 99, relation, Unresolved, "new subset")?);
    assert!(case.contains_exact_edge(1, 99, relation, Unresolved, reason)?);
    case.validate()?;
    Ok(())
}

#[test]
fn converging_derivations_keep_distinct_origins() -> TestResult {
    let mut case = Case::new();
    let receipt = node(&mut case, "receipt", Value::Null)?;
    for _ in 0..48 {
        let child = node(&mut case, "output", Value::Null)?;
        case.add_edge(edge(
            child,
            receipt,
            "derived_from",
            Observed,
            "common receipt",
        ))?;
    }
    assert_eq!(case.edge_slots(), 6);
    case.validate()?;
    let reopened = case.try_clone()?;
    for child in 2..=49 {
        assert!(reopened.contains_exact_edge(
            child,
            receipt,
            "derived_from",
            Observed,
            "common receipt"
        )?);
        assert!(!reopened.has_edge(receipt, child, "derived_from", Observed)?);
    }
    assert_publication(&reopened)?;
    Ok(())
}

// Many independent reports can share the same origin set. Each must remain
// addressable even when the expanded links exceed four times the scalar bound
#[test]
fn repeated_origin_sets_keep_each_receipt_and_both_link_directions() -> TestResult {
    use l2_workbench::evidence::MAX_EDGES;
    let mut case = Case::new();
    for _ in 0..16 {
        node(&mut case, "frame", Value::Null)?;
    }
    let reports = MAX_EDGES / 8 + 1;
    for _ in 0..reports {
        let report = node(&mut case, "report", Value::Null)?;
        for id in 1..=16 {
            case.add_edge(edge(report, id, "input", Observed, "original input"))?;
        }
        for id in (1..=16).rev() {
            case.add_edge(edge(id, report, "result", Unresolved, "candidate result"))?;
        }
    }
    assert_eq!(case.edge_count(), reports * 32);
    for report in 17..17 + u64::try_from(reports)? {
        for id in 1..=16 {
            assert!(case.contains_exact_edge(report, id, "input", Observed, "original input")?);
            assert!(case.has_edge(id, report, "result", Unresolved)?);
        }
    }
    case.validate()?;
    Ok(())
}

#[test]
fn mixed_scalar_and_shared_links_use_independent_storage_pools() -> TestResult {
    let mut case = Case::new();
    for _ in 0..16 {
        node(&mut case, "input", Value::Null)?;
    }
    for _ in 0..10 {
        case.add_edge(edge(1, 2, "alone", Observed, "repeat occurrence"))?;
    }
    for id in 1..=16 {
        case.add_edge(edge(1, id, "receipt", Observed, "common description"))?;
    }
    // Eleven descriptions and 26 positions fit in eleven eight-position slots
    assert_eq!(case.edge_slots(), 11);
    assert_eq!(case.edge_count(), 26);
    case.validate()?;
    Ok(())
}
