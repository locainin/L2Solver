use super::{
    TestResult, edge,
    fanout::{BASE, INPUTS, LINKS},
    range,
};
use l2_workbench::{
    evidence::{
        Case, DiskGraph, EdgeFilter,
        EvidenceStatus::{Observed, Unresolved},
        GraphRead, MAX_NODES, Node,
    },
    job::MemoryBudget,
};
use serde_json::json;

fn fixture() -> TestResult<Case> {
    let mut case = Case::with_blob_limit(200_000)?;
    let data: Vec<_> = (0..=255).cycle().take(140_000).collect();
    let blob = case.add_blob(&data)?;
    let digest = l2_workbench::sha256(&data);
    let source = case.add_source("capture", "pcap", 140_000, &digest, Some(&blob))?;
    case.add_source("copy", "pcap", 140_000, &digest, None)?;
    let first = case.add_node(
        "frame",
        Some(&blob),
        vec![
            range(&source, Some(3), 0, 17),
            range(&source, Some(3), 20, 7),
        ],
        json!({"sequence":123}),
    )?;
    let second = case.add_node(
        "frame",
        None,
        vec![range(&source, Some(3), 100, 50)],
        json!({}),
    )?;
    let last = case.add_node(
        "report",
        None,
        vec![range(&source, Some(4), 4_000, 10)],
        json!({}),
    )?;
    for id in [second, first, second] {
        case.add_edge(edge(last, id, "input", Observed, "ordered"))?;
    }
    for id in [first, last, first] {
        case.add_edge(edge(id, second, "input", Observed, "inbound"))?;
    }
    case.mark_incomplete("collection interrupted")?;
    case.validate()?;
    Ok(case)
}

#[test]
fn sealed_disk_graph_matches_small_case_after_reopen() -> TestResult {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("case.db");
    let case = fixture()?;
    let mut graph = DiskGraph::create(&path)?;
    assert!(DiskGraph::create(&path).is_err());
    graph.transaction(|batch| batch.append_case(&case))?;
    let meta = graph.metadata()?;
    assert_eq!(
        (meta.nodes, meta.edges, meta.sources, meta.blobs),
        (3, 6, 1, 1)
    );
    assert!(!meta.collection_complete);
    drop(graph);

    // Inline-only workspaces from earlier builds had no range table
    rusqlite::Connection::open(&path)?.execute("DROP TABLE node_ranges", [])?;
    let graph = DiskGraph::open(&path)?;
    graph.verify()?;
    assert_eq!(graph.metadata()?, meta);
    assert_eq!(graph.restore_case()?, case);
    let budget = MemoryBudget::new(3_000_000);
    let restored = graph.restore_case_with_budget(&budget)?;
    assert_eq!(restored, case);
    assert!(budget.snapshot()?.used_bytes >= 140_000);
    drop(restored);
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    assert!(
        graph
            .restore_case_with_budget(&MemoryBudget::new(64))
            .is_err()
    );

    check_page_parity(&graph, &case)
}

fn check_page_parity(graph: &DiskGraph, case: &Case) -> TestResult {
    let source = &case.sources().first().ok_or("missing source")?.id;
    for after in 0..=6 {
        assert_eq!(graph.source_page(after, 2)?, case.source_page(after, 2)?);
        assert_eq!(
            graph.limitation_page(after, 2)?,
            case.limitation_page(after, 2)?
        );
        assert_eq!(graph.node_page(after, 2)?, case.node_page(after, 2)?);
        assert_eq!(
            graph.packet_page(source, 3, after, 2)?,
            case.packet_page(source, 3, after, 2)?
        );
        for filter in [EdgeFilter::All, EdgeFilter::From(3), EdgeFilter::To(2)] {
            assert_eq!(
                graph.edge_page(filter, after, 2)?,
                case.edge_page(filter, after, 2)?
            );
        }
    }
    assert_eq!(
        graph.blob_range(source, 65_535, 7)?,
        [255, 0, 1, 2, 3, 4, 5]
    );
    assert!(graph.blob_range(source, 139_999, 2).is_err());
    assert!(graph.node_page(0, 0).is_err());
    assert!(graph.edge_page(EdgeFilter::All, 0, usize::MAX).is_err());
    Ok(())
}

#[test]
fn failed_last_link_leaves_no_graph_or_checkpoint_progress() -> TestResult {
    let temp = tempfile::tempdir()?;
    let mut graph = DiskGraph::create(&temp.path().join("case.db"))?;
    let case = fixture()?;
    let before = graph.metadata()?;
    let failed = graph.transaction(|batch| {
        batch.append_case(&case)?;
        batch.add_edge(&edge(1, 99, "lost", Observed, "bad endpoint"))
    });
    assert!(failed.is_err());
    assert_eq!(graph.metadata()?, before);
    assert_eq!(graph.node_page(0, 1)?, []);
    graph.transaction(|batch| batch.append_case(&case))?;
    graph.verify()?;
    assert_eq!(graph.restore_case()?, case);
    Ok(())
}

#[test]
fn ordered_origin_sets_exceed_legacy_node_and_edge_limits() -> TestResult {
    let temp = tempfile::tempdir()?;
    let mut graph = DiskGraph::create(&temp.path().join("large.db"))?;
    let count = u64::try_from(MAX_NODES)? + 1;
    let origins: Vec<_> = (1..=INPUTS).rev().collect();
    let mut blobs = Case::new();
    let repeated = blobs.add_blob(b"repeated")?;
    let blob = blobs.blobs().first().ok_or("missing blob")?;
    graph.transaction(|batch| {
        batch.add_blob(blob)?;
        for id in 1..count {
            let mut item = frame(id);
            if id <= INPUTS {
                item.blob = Some(repeated.clone());
            }
            batch.add_node(&item)?;
        }
        batch.add_origins(
            1,
            &vec![2; BASE],
            "existing",
            Observed,
            "retained occurrence",
        )
    })?;
    let before = graph.metadata()?;
    assert_eq!(before.edges, BASE as u64);
    let failed = graph.transaction(|batch| {
        batch.add_node(&frame(count))?;
        batch.add_origins(count, &origins, "input", Observed, "retained")?;
        batch.add_origins(count, &[7, 1, count + 1], "subset", Observed, "bad origin")
    });
    assert!(failed.is_err());
    assert_eq!(graph.metadata()?, before);
    graph.transaction(|batch| {
        batch.add_node(&frame(count))?;
        for (relation, reason) in LINKS {
            batch.add_origins(count, &origins, relation, Unresolved, reason)?;
        }
        batch.add_origins(count, &[7, 1, 7], "subset", Observed, "separate")
    })?;
    assert_eq!(graph.metadata()?.edges, BASE as u64 + INPUTS * 2 + 3);
    assert_eq!(graph.node_page(count - 1, 10)?, [frame(count)]);
    assert!(graph.restore_case().is_err());
    verify_large_publication(&graph)?;
    graph.verify()?;
    check_dense_links(&graph, count)
}

fn check_dense_links(graph: &DiskGraph, report: u64) -> TestResult {
    let mut after = 0;
    while after < BASE as u64 {
        let limit = (BASE - usize::try_from(after)?).min(513);
        let page = graph.edge_page(EdgeFilter::All, after, limit)?;
        assert_eq!(page.len(), limit);
        for (ordinal, item) in page {
            after += 1;
            assert_eq!(ordinal, after);
            assert_eq!(
                item,
                edge(1, 2, "existing", Observed, "retained occurrence")
            );
        }
    }

    for (relation, reason) in LINKS {
        let mut origin = INPUTS;
        while origin > 0 {
            let limit = usize::try_from(origin.min(513))?;
            let page = graph.edge_page(EdgeFilter::From(report), after, limit)?;
            assert_eq!(page.len(), limit);
            for (ordinal, item) in page {
                after += 1;
                assert_eq!(ordinal, after);
                assert_eq!(item, edge(report, origin, relation, Unresolved, reason));
                if matches!(origin, 1 | 7 | 1024 | 1025 | INPUTS) {
                    assert_eq!(
                        graph.edge_page(EdgeFilter::To(origin), after - 1, 1)?,
                        [(ordinal, item)]
                    );
                }
                origin -= 1;
            }
        }
    }
    for (index, origin) in [7, 1, 7].into_iter().enumerate() {
        let ordinal = after + index as u64 + 1;
        let expected = edge(report, origin, "subset", Observed, "separate");
        assert_eq!(
            graph.edge_page(EdgeFilter::To(origin), ordinal - 1, 1)?,
            [(ordinal, expected)]
        );
    }
    Ok(())
}

fn frame(id: u64) -> Node {
    Node {
        id,
        kind: "frame".into(),
        blob: None,
        ranges: Vec::new(),
        details: json!({"id":id}),
    }
}

fn check_scale_pages(graph: &impl GraphRead, nodes: u64, links: u64) -> TestResult {
    let mut after = 0;
    while after < nodes {
        let page = graph.node_page(after, 1024)?;
        assert_eq!(page.len() as u64, (nodes - after).min(1024));
        for node in page {
            after += 1;
            assert_eq!(node, frame(after));
        }
    }
    assert_eq!(graph.node_page(nodes, 1)?, []);
    after = 0;
    while after < links {
        let page = graph.edge_page(EdgeFilter::All, after, 1024)?;
        assert_eq!(page.len() as u64, (links - after).min(1024));
        for (ordinal, item) in page {
            assert_eq!(ordinal, after + 1);
            assert_eq!(
                (item.from, item.to),
                (nodes - after / 1024, after % 1024 + 1)
            );
            after = ordinal;
        }
    }
    assert_eq!(graph.edge_page(EdgeFilter::All, links, 1)?, []);
    let reverse = graph.edge_page(EdgeFilter::To(7), links - 2048, 4)?;
    assert_eq!(reverse.len(), 2);
    for (ordinal, item) in reverse {
        assert_eq!((ordinal - 1) % 1024, 6);
        assert_eq!((item.from, item.to), (nodes - (ordinal - 1) / 1024, 7));
    }
    Ok(())
}

fn scale_setting(key: &str, default: u64) -> TestResult<u64> {
    match std::env::var(key) {
        Err(std::env::VarError::NotPresent) => Ok(default),
        value => Ok(value?.parse()?),
    }
}

#[test]
#[ignore = "manual release qualification using L2_GRAPH_NODES and L2_GRAPH_LINKS"]
fn disk_graph_scale_qualification() -> TestResult {
    let nodes = scale_setting("L2_GRAPH_NODES", 100_000)?;
    let links = scale_setting("L2_GRAPH_LINKS", 1_000_000)?;
    assert!((10_000..=10_000_000).contains(&nodes));
    assert!((2048..=(nodes - 1024) * 1024).contains(&links));
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("scale.db");
    let mut graph = DiskGraph::create(&path)?;
    for start in (0..nodes).step_by(8192) {
        graph.transaction(|batch| {
            for id in start + 1..=(start + 8192).min(nodes) {
                batch.add_node(&frame(id))?;
            }
            Ok(())
        })?;
    }
    // Many independent reports refer to the same set of observed inputs
    let members: Vec<_> = (1..=1024).collect();
    graph.transaction(|batch| {
        for start in (0..links).step_by(1024) {
            let length =
                usize::try_from((links - start).min(1024)).map_err(std::io::Error::other)?;
            let inputs = members
                .get(..length)
                .ok_or_else(|| std::io::Error::other("inputs"))?;
            batch.add_origins(nodes - start / 1024, inputs, "input", Observed, "recorded")?;
        }
        Ok(())
    })?;
    let identity = graph.metadata()?;
    assert_eq!((identity.nodes, identity.edges), (nodes, links));
    drop(graph);
    let graph = DiskGraph::open(&path)?;
    graph.verify()?;
    assert_eq!(graph.metadata()?, identity);
    if nodes > MAX_NODES as u64 {
        assert!(graph.restore_case().is_err());
        verify_large_publication(&graph)?;
    } else if links <= 100_000 {
        // At the small end, compare the same logical pages with the in-memory reader
        let restored = graph.restore_case()?;
        check_scale_pages(&restored, nodes, links)?;
    }
    check_scale_pages(&graph, nodes, links)?;
    eprintln!(
        "{nodes} nodes, {links} links, {} disk bytes, SHA-256 {}",
        std::fs::metadata(path)?.len(),
        identity.sha256
    );
    Ok(())
}

#[test]
fn independently_damaged_records_are_rejected() -> TestResult {
    let temp = tempfile::tempdir()?;
    let case = fixture()?;
    for (number, sql) in [
        "UPDATE chunks SET content=zeroblob(length(content)) WHERE part=1",
        "UPDATE nodes SET body=CAST(json_set(body,'$.details.sequence',999) AS BLOB) WHERE id=1",
        "DELETE FROM packets WHERE node=1",
        "INSERT INTO node_ranges VALUES(1,0,CAST('[]' AS BLOB))",
        "UPDATE bindings SET base=50 WHERE base=1",
        "UPDATE origin_sets SET digest=zeroblob(32) WHERE id=1",
    ]
    .into_iter()
    .enumerate()
    {
        let path = temp.path().join(format!("damaged-{number}.db"));
        let mut graph = DiskGraph::create(&path)?;
        graph.transaction(|batch| batch.append_case(&case))?;
        drop(graph);
        let writer = rusqlite::Connection::open(&path)?;
        assert_eq!(writer.execute(sql, [])?, 1);
        drop(writer);
        let graph = DiskGraph::open(&path)?;
        assert!(graph.verify().is_err(), "{sql}");
        assert!(graph.restore_case().is_err(), "{sql}");
    }
    Ok(())
}

#[test]
fn partial_writes_cannot_be_sealed_even_if_the_caller_catches_an_error() -> TestResult {
    let temp = tempfile::tempdir()?;
    let mut graph = DiskGraph::create(&temp.path().join("reject.db"))?;
    let case = fixture()?;
    let blob = case.blobs().first().ok_or("missing blob")?;
    let before = graph.metadata()?;
    assert!(graph.transaction(|batch| batch.add_blob(blob)).is_err());
    let result = graph.transaction(|batch| {
        batch.add_node(&frame(1))?;
        assert!(
            batch
                .add_origins(1, &[1, 2], "input", Observed, "bad origin")
                .is_err()
        );
        Ok(())
    });
    assert!(result.is_err());
    assert_eq!(graph.metadata()?, before);
    graph.verify()?;
    Ok(())
}

#[test]
fn identity_is_independent_of_grouping_and_batch_boundaries() -> TestResult {
    let temp = tempfile::tempdir()?;
    let mut grouped = DiskGraph::create(&temp.path().join("grouped.db"))?;
    let mut scalar = DiskGraph::create(&temp.path().join("scalar.db"))?;
    grouped.transaction(|batch| {
        for id in 1..=3 {
            batch.add_node(&frame(id))?;
        }
        batch.add_origins(3, &[2, 2, 1], "input", Observed, "all")
    })?;
    for id in 1..=3 {
        scalar.transaction(|batch| batch.add_node(&frame(id)))?;
    }
    for id in [2, 2, 1] {
        scalar.transaction(|batch| batch.add_edge(&edge(3, id, "input", Observed, "all")))?;
    }
    grouped.verify()?;
    scalar.verify()?;
    assert_eq!(grouped.metadata()?, scalar.metadata()?);
    Ok(())
}

#[test]
fn import_preserves_repeated_limitation_records() -> TestResult {
    let temp = tempfile::tempdir()?;
    let mut graph = DiskGraph::create(&temp.path().join("limits.db"))?;
    let mut document: serde_json::Value = serde_json::from_slice(&Case::new().to_json()?)?;
    *document
        .get_mut("limitations")
        .ok_or("missing limitations")? = json!(["partial", "other", "partial"]);
    let case = Case::from_json(&serde_json::to_vec(&document)?)?;
    assert_eq!(case.limitations().len(), 3);
    graph.transaction(|batch| batch.append_case(&case))?;
    assert_eq!(
        graph.limitation_page(1, 2)?,
        [(2, "other".into()), (3, "partial".into())]
    );
    assert_eq!(graph.restore_case()?, case);
    Ok(())
}

#[test]
fn direct_inserts_retain_unsigned_packet_extremes_and_empty_blobs() -> TestResult {
    let temp = tempfile::tempdir()?;
    let mut graph = DiskGraph::create(&temp.path().join("direct.db"))?;
    let mut case = Case::new();
    let blob = case.add_blob(&[])?;
    let source = case.add_source(
        "capture",
        "pcap",
        u64::MAX,
        &l2_workbench::sha256(b"capture"),
        None,
    )?;
    let spans = vec![
        range(&source, Some(u64::MAX), u64::MAX - 1, 1);
        l2_workbench::evidence::MAX_NODE_RANGES
    ];
    case.add_node("frame", Some(&blob), spans, json!({}))?;
    case.mark_incomplete("end of input")?;
    graph.transaction(|batch| {
        for record in case.blobs() {
            batch.add_blob(record)?;
        }
        for record in case.sources() {
            batch.add_source(record)?;
        }
        for node in case.nodes() {
            batch.add_node(node)?;
        }
        batch.mark_incomplete("end of input")
    })?;
    assert_eq!(graph.blob_length(&blob)?, 0);
    assert_eq!(graph.blob_range(&blob, 0, 0)?.len(), 0);
    assert_eq!(graph.packet_page(&source, u64::MAX, 0, 1)?, case.nodes());
    assert_eq!(
        graph.source_page(0, 1)?.first().map(|(_, s)| s.length),
        Some(u64::MAX)
    );
    assert_eq!(graph.restore_case()?, case);
    Ok(())
}

#[test]
fn paged_publication_matches_memory_including_receipts() -> TestResult {
    use l2_workbench::evidence::write_published_case;
    let mut case = fixture()?;
    case.add_bytes_node(
        "record_parse_receipt",
        br#"{"z": [1,2],"a":"test"}"#,
        vec![],
        json!({"representation":"json_blob"}),
    )?;
    for _ in 0..2100 {
        case.add_edge(edge(1, 2, "input", Observed, "across pages"))?;
    }
    let scope = json!({"kind":"flow","flow_id":11});
    let temp = tempfile::tempdir()?;
    let mut graph = DiskGraph::create(&temp.path().join("publication.db"))?;
    graph.transaction(|batch| batch.append_case(&case))?;
    let mut expected = Vec::new();
    let identity = write_published_case(&case, &scope, 3, &mut expected, None)?;
    let mut output = Vec::new();
    let usage = graph.write_published_case(&scope, 3, &mut output, None)?;
    assert_eq!(usage, identity);
    assert_eq!(output, expected);
    assert!(
        graph
            .write_published_case(&scope, 3, std::io::sink(), Some(&MemoryBudget::new(64)))
            .is_err()
    );
    Ok(())
}

fn verify_large_publication(graph: &DiskGraph) -> TestResult {
    use l2_workbench::evidence::{
        PUBLISHED_EVIDENCE_ENCODING_VERSION, PublishedEvent, PublishedEvidenceLimits,
        visit_published_evidence,
    };
    use std::io::{BufReader, BufWriter, Seek, Write};
    let memory = MemoryBudget::new(8 << 20);
    let mut file = tempfile::tempfile()?;
    let mut writer = BufWriter::new(&mut file);
    let usage =
        graph.write_published_case(&json!({"kind":"test"}), 1, &mut writer, Some(&memory))?;
    writer.flush()?;
    drop(writer);
    assert_eq!(file.metadata()?.len(), usage.encoded_bytes);
    assert_eq!(memory.snapshot()?.used_bytes, 0);
    file.rewind()?;
    let mut counts = (0_u64, 0_u64);
    visit_published_evidence(
        PUBLISHED_EVIDENCE_ENCODING_VERSION,
        BufReader::new(file),
        PublishedEvidenceLimits::new(64 << 30, 1 << 20),
        |item| {
            match item {
                PublishedEvent::Node(..) => counts.0 += 1,
                PublishedEvent::Edge(_) => counts.1 += 1,
                _ => {}
            }
            Ok(())
        },
    )?;
    let meta = graph.metadata()?;
    assert_eq!(counts, (meta.nodes, meta.edges));
    Ok(())
}

#[path = "disk_graph/differential.rs"]
mod differential;

#[test]
fn ordered_edge_pages_bound_prefixes_and_resume_inside_groups() -> TestResult {
    use std::borrow::Cow;

    let temp = tempfile::tempdir()?;
    let mut case = fixture()?;
    for n in 0..2_111 {
        case.add_edge(edge(3, (n % 2) + 1, "derived", Observed, "ordered"))?;
    }
    let mut disk = DiskGraph::create(&temp.path().join("ordered.sqlite"))?;
    disk.transaction(|batch| batch.append_case(&case))?;
    let count = case.edge_count();
    assert_eq!(count, 2_117);
    for (start, end) in [
        (0, 0),
        (0, 1_028),
        (5, 2_107),
        (1_005, count),
        (count, count),
    ] {
        let all_edges = case.edges()?;
        let mut expected = all_edges.get(start..end).ok_or("range")?.iter();
        let mut disk_pages = disk.edge_pages(start, Some(end));
        for borrowed in case.edge_pages(start, Some(end)) {
            let borrowed = borrowed?;
            let retained = disk_pages.next().ok_or("missing disk page")??;
            assert!(matches!(borrowed, Cow::Borrowed(_)));
            assert!(matches!(retained, Cow::Owned(_)));
            assert!(borrowed.len() <= 1_024);
            assert_eq!(borrowed, retained);
            for item in retained.iter() {
                assert_eq!(expected.next(), Some(item));
            }
        }
        assert!(disk_pages.next().is_none());
        assert!(expected.next().is_none());
    }
    for (start, end) in [(count + 1, None), (1, Some(0)), (0, Some(count + 1))] {
        for mut pages in [case.edge_pages(start, end), disk.edge_pages(start, end)] {
            assert!(matches!(pages.next(), Some(Err(_))));
            assert!(
                pages.next().is_none(),
                "a bad cursor must terminate the scan"
            );
        }
    }
    Ok(())
}

#[test]
fn workspace_policy_keeps_small_case_wire_and_charges() -> TestResult {
    use l2_workbench::evidence::{EvidenceError, MAX_EDGES, MAX_PAGED_EDGES};
    let budget = MemoryBudget::new(8 << 20);
    let mut case = Case::with_memory_budget(&budget)?;
    case.add_node("input", None, vec![], json!({}))?;
    case.add_node("receipt", None, vec![], json!({}))?;
    let original = case.to_json()?;
    let aborted = case.transaction(|case| {
        case.enable_paged_relationships();
        Err::<(), _>(EvidenceError::InvalidJson)
    });
    assert_eq!(aborted, Err(EvidenceError::InvalidJson));
    assert_eq!(case.relationship_limit(), MAX_EDGES);
    let before = case.charged_memory_bytes().ok_or("missing charge")?;
    case.enable_paged_relationships();
    assert_eq!(case.relationship_limit(), MAX_PAGED_EDGES);
    assert_eq!(case.charged_memory_bytes(), Some(before));
    assert_eq!(case.to_json()?, original);
    let legacy = Case::from_json(&original)?;
    assert_eq!(legacy.relationship_limit(), MAX_EDGES);
    Ok(())
}

#[test]
#[cfg(target_pointer_width = "64")]
fn active_graph_round_trips_more_than_a_legacy_case() -> TestResult {
    use l2_workbench::evidence::{CaseSnapshotLimits, MAX_BLOBS};
    let dir = tempfile::tempdir()?;
    let budget = MemoryBudget::new(256 << 20);
    let mut case = Case::with_memory_budget(&budget)?;
    case.enable_paged_relationships();
    let source = case.add_source("input", "raw", 8, &l2_workbench::sha256(&[0; 8]), None)?;
    // Every frame has distinct bytes and two observations, crossing all three
    // stream limits while the active memory lease is still affordable
    for index in 0..=MAX_BLOBS {
        let id = case.add_bytes_node(
            "derived",
            &index.to_le_bytes(),
            vec![range(&source, Some(1), 0, 4), range(&source, Some(2), 4, 4)],
            json!({}),
        )?;
        assert_eq!(id, index as u64 + 1);
    }
    case.validate()?;
    assert_eq!(case.resource_usage().source_ranges, (MAX_BLOBS + 1) * 2);
    assert!(case.to_json().is_err());
    assert!(serde_json::to_writer(std::io::sink(), &case).is_err());
    let mut snapshot = Vec::new();
    let mut pack = Vec::new();
    assert!(
        case.write_snapshot(
            &mut snapshot,
            &mut pack,
            CaseSnapshotLimits::new(128 << 20, 128 << 20)
        )
        .is_err()
    );
    assert!(snapshot.is_empty() && pack.is_empty());
    let mut graph = DiskGraph::create(&dir.path().join("active.db"))?;
    graph.transaction(|batch| batch.append_case(&case))?;
    assert!(graph.restore_case().is_err());
    let denied = MemoryBudget::new(1024);
    assert!(
        graph
            .restore_case_with_paged_relationships(Some(&denied))
            .is_err()
    );
    assert_eq!(denied.snapshot()?.used_bytes, 0);
    let mut restored = graph.restore_case_with_paged_relationships(Some(&budget))?;
    assert_eq!(case, restored);
    assert_eq!(
        restored.add_node("continued", None, vec![], json!({}))?,
        MAX_BLOBS as u64 + 2
    );
    Ok(())
}

#[test]
fn workspace_relationship_policy_is_explicit_on_restore() -> TestResult {
    use l2_workbench::evidence::{CaseSnapshotLimits, MAX_EDGES, MAX_PAGED_EDGES};
    let temp = tempfile::tempdir()?;
    let budget = MemoryBudget::new(8 << 20);
    let mut case = Case::with_memory_budget(&budget)?;
    case.enable_paged_relationships();
    case.add_node("input", None, vec![], json!({}))?;
    case.add_node("receipt", None, vec![], json!({}))?;
    for index in 0..=MAX_EDGES {
        case.add_edge(edge(
            1,
            2,
            "supports",
            Observed,
            &format!("sample {}", index % 257),
        ))?;
    }
    assert_eq!(
        (case.edge_slots(), case.edge_count()),
        (MAX_EDGES + 1, MAX_EDGES + 1)
    );
    assert!(case.contains_exact_edge(1, 2, "supports", Observed, "sample 256")?);
    let prefix = case.checkpoint_prefix()?;
    assert!(case.to_json().is_err());
    assert!(serde_json::to_writer(std::io::sink(), &case).is_err());
    let mut snapshot = Vec::new();
    let mut pack = Vec::new();
    assert!(
        case.write_snapshot(
            &mut snapshot,
            &mut pack,
            CaseSnapshotLimits::new(64 << 20, 64 << 20)
        )
        .is_err()
    );
    assert!(snapshot.is_empty() && pack.is_empty());
    let mut graph = DiskGraph::create(&temp.path().join("active.db"))?;
    graph.transaction(|batch| batch.append_case(&case))?;
    assert!(graph.restore_case().is_err());
    let mut restored = graph.restore_case_with_paged_relationships(Some(&budget))?;
    assert_eq!(restored.relationship_limit(), MAX_PAGED_EDGES);
    assert_eq!(restored, case);
    assert!(prefix.matches(&restored)?);
    assert_eq!(restored.try_clone()?.relationship_limit(), MAX_PAGED_EDGES);
    restored.add_edge(edge(2, 1, "tested_by", Observed, "new suffix"))?;
    assert!(restored.has_edge(2, 1, "tested_by", Observed)?);
    assert!(!case.has_edge(2, 1, "tested_by", Observed)?);
    assert!(prefix.matches(&restored)?);
    Ok(())
}

#[test]
#[ignore = "manual live spill qualification with ten million logical relationships"]
fn active_relationship_scale_qualification() -> TestResult {
    use l2_workbench::evidence::{EvidenceError, MAX_PAGED_EDGES};
    let budget = MemoryBudget::new(8 << 20);
    let mut case = Case::with_memory_budget(&budget)?;
    case.enable_paged_relationships();
    for kind in ["origin", "one", "two"] {
        case.add_node(kind, None, vec![], json!({}))?;
    }
    for n in 0..MAX_PAGED_EDGES {
        case.add_edge(edge(
            1,
            if n.is_multiple_of(2) { 2 } else { 3 },
            "input",
            Observed,
            "grouped",
        ))?;
    }
    assert_eq!(case.edge_count(), 10_000_000);
    assert!(case.edge_slots() < case.relationship_limit());
    assert_eq!(
        case.add_edge(edge(1, 2, "input", Observed, "grouped")),
        Err(EvidenceError::QuotaExceeded {
            field: "edges",
            maximum: MAX_PAGED_EDGES
        })
    );
    let mut count: usize = 0;
    for page in case.edge_pages(0, None) {
        for link in page?.iter() {
            assert_eq!(
                (link.from, link.to),
                (1, if count.is_multiple_of(2) { 2 } else { 3 })
            );
            count += 1;
        }
    }
    assert_eq!(count, MAX_PAGED_EDGES);
    assert!(budget.snapshot()?.used_bytes < 1 << 20);
    Ok(())
}

#[test]
fn workspace_resume_avoids_duplicate_node_arrays() -> TestResult {
    let mut case = Case::new();
    let count = 1025;
    for _ in 0..count {
        case.add_node("sample", None, Vec::new(), serde_json::Value::Null)?;
    }
    let temp = tempfile::tempdir()?;
    let mut graph = DiskGraph::create(&temp.path().join("graph"))?;
    graph.transaction(|batch| batch.append_case(&case))?;
    // Enough for the actual prefix plus a short continuation, not two full vectors
    let budget = MemoryBudget::new(u64::try_from((count + 64) * (size_of::<Node>() + 8))?);
    let mut restored = graph.restore_case_with_paged_relationships(Some(&budget))?;
    assert_eq!(restored, case);
    restored.add_node("next", None, Vec::new(), serde_json::Value::Null)?;
    restored.validate()?;
    Ok(())
}

#[test]
fn mapped_nodes_do_not_retain_caller_scratch() -> TestResult {
    let budget = MemoryBudget::new(32 << 10);
    let mut case = Case::with_memory_budget(&budget)?;
    case.enable_paged_relationships();
    let source = case.add_source("sample", "pcap", 5, &l2_workbench::sha256(b"hello"), None)?;
    let mut spans = Vec::with_capacity(4096);
    let mut span = range(&source, Some(42), 2, 3);
    span.source.reserve(65536);
    spans.push(span);
    let id = case.add_bytes_node("slice", b"llo", spans, json!(null))?;
    assert_eq!(
        case.node(id).ok_or("missing slice")?.ranges,
        [range(&source, Some(42), 2, 3)]
    );
    let temp = tempfile::tempdir()?;
    let mut graph = DiskGraph::create(&temp.path().join("graph"))?;
    graph.transaction(|batch| batch.append_case(&case))?;
    assert_eq!(
        case.packet_page(&source, 42, 0, 1)?,
        graph.packet_page(&source, 42, 0, 1)?
    );
    Ok(())
}

#[test]
fn streamed_graph_blobs_are_exact_and_transactional() -> TestResult {
    use std::io::{self, Read};
    let temp = tempfile::tempdir()?;
    let mut graph = DiskGraph::create(&temp.path().join("stream"))?;
    let before = graph.metadata()?;
    let length = 2 * 1024 * 1024 + 1;
    let id = format!("sha256:{}", l2_workbench::sha256(&vec![7; length]));
    let size = u64::try_from(length)?;
    for (byte, supplied) in [(7, size - 1), (7, size + 1), (8, size)] {
        let rejected = graph.transaction(|batch| {
            // Even a swallowed failure must poison the entire append
            assert!(
                batch
                    .add_blob_reader(&id, size, io::repeat(byte).take(supplied))
                    .is_err()
            );
            Ok(())
        });
        assert!(rejected.is_err());
        assert_eq!(graph.metadata()?, before);
    }
    let mut item = frame(1);
    item.blob = Some(id.clone());
    graph.transaction(|batch| {
        batch.add_blob_reader(&id, size, io::repeat(7).take(size))?;
        batch.add_node(&item)
    })?;
    graph.verify()?;
    assert_eq!(graph.blob_range(&id, size - 2, 2)?, [7, 7]);
    assert_eq!(graph.node_page(0, 1)?, [item]);
    Ok(())
}

fn chunked_case(count: usize) -> TestResult<Case> {
    let mut case = Case::new();
    let source = case.add_source(
        "capture",
        "pcap",
        count as u64,
        &l2_workbench::sha256(b"capture"),
        None,
    )?;
    let parent = case.add_bytes_node("http_message_candidate", b"{}", vec![], json!({
        "representation":"json_blob","framing":{"kind":"chunked"},"chunk_count":count,"status":"partial"
    }))?;
    let body = case.add_node(
        "http_body",
        None,
        (0..count)
            .map(|n| range(&source, Some(1), n as u64, 1))
            .collect(),
        json!({"input_ranges_receipt":parent,"input_ranges_pointer":"/body/chunks",
            "input_range_count":count,"status":"partial"}),
    )?;
    case.add_edge(edge(parent, body, "derived_from", Unresolved, "partial"))?;
    case.validate()?;
    Ok(case)
}

#[test]
fn chunked_body_spans_graph_pages() -> TestResult {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("case.db");
    let mut graph = DiskGraph::create(&path)?;
    let case = chunked_case(65_536)?;
    graph.transaction(|batch| batch.append_case(&case))?;
    let source = &case.sources().first().ok_or("missing source")?.id;
    assert_eq!(
        graph.packet_page(source, 1, 0, 1)?,
        case.packet_page(source, 1, 0, 1)?
    );
    assert_eq!(graph.restore_case()?, case);
    drop(graph);
    let writer = rusqlite::Connection::open(&path)?;
    assert_eq!(
        writer.execute("DELETE FROM node_ranges WHERE part=1", [])?,
        1
    );
    drop(writer);
    let graph = DiskGraph::open(&path)?;
    assert!(graph.node_page(1, 1).is_err());
    assert!(graph.verify().is_err());
    Ok(())
}

#[test]
fn workspace_chunk_parent_uses_pinned_edges() -> TestResult {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("case.db");
    let mut graph = DiskGraph::create(&path)?;
    let case = chunked_case(2)?;
    graph.transaction(|batch| {
        batch.append_case(&case)?;
        batch.add_origins(2, &vec![1; 16_384], "input", Observed, "ordered")
    })?;
    drop(graph);
    let restored = DiskGraph::open(&path)?.restore_workspace_case(None, temp)?;
    assert_eq!(restored.edge_count(), 16_385);
    restored.validate()?;
    Ok(())
}
