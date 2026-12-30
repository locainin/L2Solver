//! Compare ordered, duplicate-preserving graph semantics across storage engines

use super::{Case, DiskGraph, EdgeFilter, GraphRead, Observed, TestResult, Unresolved, edge};
use l2_workbench::evidence::write_published_case;
use proptest::prelude::*;
use serde_json::json;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]
    #[test]
    fn ordered_graph_and_publication_survive_reopen(
        objects in prop::collection::vec(prop::collection::vec(0u8..8, 0..64), 2..33),
        links in prop::collection::vec((any::<u8>(), any::<u8>(), any::<bool>()), 0..129),
        page in 1usize..24,
        incomplete in any::<bool>(),
    ) {
        compare(&objects, &links, page, incomplete)
            .map_err(|error| TestCaseError::fail(error.to_string()))?;
    }
}

fn compare(
    objects: &[Vec<u8>],
    links: &[(u8, u8, bool)],
    page: usize,
    incomplete: bool,
) -> TestResult {
    let mut case = Case::new();
    for (ordinal, bytes) in objects.iter().enumerate() {
        case.add_bytes_node("frame", bytes, Vec::new(), json!({"ordinal": ordinal}))?;
    }
    let count = u64::try_from(objects.len())?;
    for &(a, b, observed) in links {
        // Keep both orientations and repeated observations in their insertion order
        let from = 1 + u64::from(a) % count;
        let to = 1 + (from + u64::from(b) % (count - 1)) % count;
        let status = if observed { Observed } else { Unresolved };
        case.add_edge(edge(from, to, "input", status, "ordered"))?;
    }
    if incomplete {
        case.mark_incomplete("observations missing")?;
    }
    let root = tempfile::tempdir()?;
    let path = root.path().join("graph.db");
    let mut graph = DiskGraph::create(&path)?;
    graph.transaction(|batch| batch.append_case(&case))?;
    drop(graph);
    let stored = DiskGraph::open(&path)?;
    let scope = json!({"kind":"flow","flow_id":1});
    let mut bytes = Vec::new();
    let identity = write_published_case(&case, &scope, 1, &mut bytes, None)?;
    let mut actual = Vec::new();
    let published = stored.write_published_case(&scope, 1, &mut actual, None)?;
    assert_eq!(published, identity);
    assert_eq!(actual, bytes);
    for filter in [EdgeFilter::All, EdgeFilter::From(count), EdgeFilter::To(1)] {
        let mut cursor = 0;
        loop {
            let expected = case.edge_page(filter, cursor, page)?;
            let rows = stored.edge_page(filter, cursor, page)?;
            assert_eq!(rows, expected);
            let Some((last, _)) = rows.last() else { break };
            assert!(*last > cursor);
            cursor = *last;
        }
    }
    Ok(())
}
