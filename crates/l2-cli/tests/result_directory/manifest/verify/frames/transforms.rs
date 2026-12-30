//! Reconcile terminal transform proofs with gap bitmaps and promoted frames

use super::*;
use serde_json::Value;

fn row(id: u64, kind: &str, details: Value) -> Node {
    Node {
        id,
        kind: kind.into(),
        blob: None,
        ranges: vec![],
        details,
    }
}

fn link(from: u64, to: u64, relation: &str) -> Edge {
    Edge {
        from,
        to,
        relation: relation.into(),
        reason: "test".into(),
        status: if relation == "unfinished_transforms" {
            EvidenceStatus::Unresolved
        } else {
            EvidenceStatus::Observed
        },
    }
}

fn proof(id: u64, start: usize, count: usize, mask: &str) -> Node {
    let mut node = row(
        id,
        "framing_transform_page",
        json!({
            "version":1, "receipt_node":5, "input_node":4, "first_frame":start,
            "frame_count":count, "checked_frames":1, "checked_outputs":2,
            "bitmap_hex":mask, "encoding":"bitmap_lsb0"
        }),
    );
    node.blob = Some(format!("sha256:{}", l2_workbench::sha256(b"traces")));
    node
}

struct Fixture {
    checked: Node,
    gap: Node,
    analysis: Node,
    links: Vec<Edge>,
}

impl Fixture {
    fn new() -> Self {
        Self {
            checked: proof(7, 0, 3, "01"),
            gap: row(
                8,
                "framing_search_gaps",
                json!({
                    "version":1, "receipt_node":5, "first_frame":0, "frame_count":3,
                    "encoding":"bitmap_lsb0", "bitmap_hex":"02", "inconclusive":1,
                    "blocked_reason":"candidate_limit", "blocked_bitmap_hex":"02"
                }),
            ),
            analysis: row(
                10,
                "framing_analysis",
                json!({
                    "version":1,"input_node":4,"receipt_node":5,"first_frame":0,
                    "end_frame":3,"frame_width":1,"content_negative":1,"inconclusive":1,
                    "scheduled_children":1,"transform_discovery":true,
                    "checked_frames":1, "checked_outputs":2
                }),
            ),
            links: vec![
                link(8, 5, "unfinished_transforms"),
                link(5, 9, "materialized"),
                link(10, 5, "analyzed_frames"),
                link(7, 5, "checked_transforms"),
            ],
        }
    }

    fn verify(&self) -> io::Result<()> {
        let mut ledger = decoded_page("valid", b"abc", vec![])?;
        ledger.node(&self.checked, Some(6))?;
        ledger.node(&self.gap, None)?;
        let digest = l2_workbench::sha256(b"c");
        let mut child = row(
            9,
            "custom_protocol_frame",
            json!({
                "input_node":4,"sha256":digest,"frame_index":2,"stream_start":2,"stream_end":3
            }),
        );
        child.blob = Some(format!("sha256:{digest}"));
        ledger.node(&child, Some(1))?;
        ledger.node(&self.analysis, None)?;
        decoded_links(&mut ledger, "valid")?;
        for edge in &self.links {
            ledger.edge(edge)?;
        }
        let mut totals = Totals::default();
        ledger.finish(&mut totals)?;
        totals.check((0, 1), 0)
    }
}

fn fields(node: &mut Node) -> io::Result<&mut serde_json::Map<String, Value>> {
    node.details
        .as_object_mut()
        .ok_or_else(|| invalid("invalid fixture"))
}

#[test]
fn transform_pages_require_exact_disjoint_masks_and_totals() -> io::Result<()> {
    Fixture::new().verify()?;
    for (key, value) in [
        ("bitmap_hex", json!("02")), // overlaps the unresolved search
        ("bitmap_hex", json!("04")), // promoted as a child
        ("bitmap_hex", json!("81")), // non-zero padding
        ("bitmap_hex", json!("00")),
        ("bitmap_hex", json!("GG")),
        ("bitmap_hex", json!("0100")),
        ("frame_count", json!(2)),
        ("first_frame", json!(1)),
        ("input_node", json!(1)),
        ("receipt_node", json!(6)),
        ("checked_frames", json!(2)),
        ("version", json!(2)),
        ("encoding", json!("bitmap_msb0")),
    ] {
        let mut f = Fixture::new();
        fields(&mut f.checked)?.insert(key.into(), value.clone());
        assert!(f.verify().is_err(), "{key} = {value}");
    }
    for outputs in [0, 33] {
        let mut f = Fixture::new();
        fields(&mut f.checked)?.insert("checked_outputs".into(), json!(outputs));
        fields(&mut f.analysis)?.insert("checked_outputs".into(), json!(outputs));
        assert!(f.verify().is_err());
    }
    for key in ["checked_outputs", "checked_frames"] {
        let mut f = Fixture::new();
        fields(&mut f.analysis)?.insert(key.into(), json!(3));
        assert!(f.verify().is_err(), "{key}");
        fields(&mut f.analysis)?.remove(key);
        assert!(f.verify().is_err(), "missing {key}");
    }
    Ok(())
}

#[test]
fn transform_pages_require_typed_links_and_retained_traces() -> io::Result<()> {
    for edge in [
        None,
        Some(link(7, 5, "analyzed_frames")),
        Some(link(7, 4, "checked_transforms")),
        Some(Edge {
            status: EvidenceStatus::Unresolved,
            ..link(7, 5, "checked_transforms")
        }),
    ] {
        let mut f = Fixture::new();
        f.links.pop();
        f.links.extend(edge);
        assert!(f.verify().is_err());
    }
    let mut f = Fixture::new();
    f.links.push(link(7, 5, "checked_transforms"));
    assert!(f.verify().is_err());
    let mut f = Fixture::new();
    f.checked.blob = None;
    assert!(f.verify().is_err());
    let mut f = Fixture::new();
    f.checked.ranges.push(l2_workbench::evidence::SourceRange {
        source: "unrelated".into(),
        packet: Some(1),
        offset: 0,
        length: 1,
    });
    assert!(f.verify().is_err());
    let mut ledger = decoded_page("raw", b"abc", vec![])?;
    assert!(ledger.node(&proof(7, 0, 3, "01"), Some(6)).is_err());
    let mut ledger = decoded_page("valid", b"abc", vec![])?;
    assert!(ledger.node(&proof(7, 0, 3, "01"), Some(0)).is_err());
    Ok(())
}

#[test]
fn transform_pages_allow_only_nonempty_blocked_gap_subsets() -> io::Result<()> {
    for reason in ["proposal_limit", "depth_limit"] {
        let mut f = Fixture::new();
        fields(&mut f.gap)?.insert("blocked_reason".into(), json!(reason));
        f.verify()?;
    }
    for (key, value) in [
        ("blocked_reason", json!("other")),
        ("blocked_bitmap_hex", json!("00")),
        ("blocked_bitmap_hex", json!("03")),
        ("blocked_bitmap_hex", json!("0200")),
        ("blocked_bitmap_hex", json!("82")),
    ] {
        let mut f = Fixture::new();
        fields(&mut f.gap)?.insert(key.into(), value.clone());
        assert!(f.verify().is_err(), "{key} = {value}");
        fields(&mut f.gap)?.remove(key);
        assert!(f.verify().is_err(), "missing {key}");
    }
    let mut ledger = decoded_page("raw", b"abc", vec![])?;
    assert!(ledger.node(&Fixture::new().gap, None).is_err());
    Ok(())
}

fn blocked(cursor: usize) -> io::Result<()> {
    let mut ledger = decoded_page(
        "valid",
        &[42; 4099],
        vec![BlockedFrame {
            receipt_node: 5,
            analyzed_prefix: cursor,
            deferred: 4099 - cursor,
        }],
    )?;
    let mask = format!("01{}", "00".repeat(511));
    ledger.node(&proof(8, 0, 4096, &mask), Some(6))?;
    decoded_links(&mut ledger, "valid")?;
    ledger.edge(&link(5, 7, "indexed_frames"))?;
    ledger.edge(&link(8, 5, "checked_transforms"))?;
    let mut totals = Totals::default();
    ledger.finish(&mut totals)?;
    totals.check(((4099 - cursor) as u64, 0), 0)
}

#[test]
fn transform_pages_require_unique_whole_pages_before_the_cursor() -> io::Result<()> {
    blocked(4096)?;
    assert!(blocked(0).is_err());
    let mut ledger = decoded_page("valid", b"abc", vec![])?;
    ledger.node(&proof(7, 0, 3, "01"), Some(6))?;
    assert!(ledger.node(&proof(8, 0, 3, "02"), Some(6)).is_err());
    let mut ledger = decoded_page("valid", b"abc", vec![])?;
    ledger.node(&Fixture::new().gap, None)?;
    assert!(ledger.node(&proof(9, 0, 3, "02"), Some(6)).is_err());
    Ok(())
}

#[test]
fn transform_pages_count_across_a_materialized_prefix_and_partial_tail() -> io::Result<()> {
    // Two individually materialized frames leave a partial first search page
    let mut ledger = decoded_partition("valid", &[42; 4102], vec![], 2, 2)?;
    let digest = l2_workbench::sha256(&[42; 2]);
    for index in 0..2 {
        let mut child = row(
            8 + index,
            "custom_protocol_frame",
            json!({
                "input_node":4, "frame_index":index, "sha256":digest,
                "stream_start":2*index, "stream_end":2*index+2
            }),
        );
        child.blob = Some(format!("sha256:{digest}"));
        ledger.node(&child, Some(2))?;
    }
    let first = format!("01{}", "00".repeat(255));
    ledger.node(&proof(10, 2, 2046, &first), Some(6))?;
    ledger.node(&proof(11, 2048, 3, "04"), Some(6))?;
    let gap = row(
        12,
        "framing_search_gaps",
        json!({
            "version":1, "receipt_node":5, "first_frame":2048, "frame_count":3,
            "encoding":"bitmap_lsb0", "bitmap_hex":"03", "inconclusive":2,
            "blocked_reason":"depth_limit", "blocked_bitmap_hex":"02"
        }),
    );
    ledger.node(&gap, None)?;
    let analysis = row(
        13,
        "framing_analysis",
        json!({
            "version":1, "input_node":4, "receipt_node":5, "first_frame":2,
            "end_frame":2051, "frame_width":2, "content_negative":2047, "inconclusive":2,
            "scheduled_children":0, "transform_discovery":true, "checked_frames":2,
            "checked_outputs":4
        }),
    );
    ledger.node(&analysis, None)?;
    decoded_links(&mut ledger, "valid")?;
    for edge in [
        link(5, 7, "indexed_frames"),
        link(5, 8, "materialized"),
        link(5, 9, "materialized"),
        link(10, 5, "checked_transforms"),
        link(11, 5, "checked_transforms"),
        link(12, 5, "unfinished_transforms"),
        link(13, 5, "analyzed_frames"),
    ] {
        ledger.edge(&edge)?;
    }
    let mut totals = Totals::default();
    ledger.finish(&mut totals)?;
    totals.check((0, 2), 0)
}

#[test]
fn terminal_page_marks_inline_json_unambiguously() -> io::Result<()> {
    let mut fixture = Fixture::new();
    fields(&mut fixture.checked)?.insert("representation".into(), json!("json_blob"));
    fixture.verify()?;
    for wrong in [Value::Null, json!("omitted"), json!("raw")] {
        fields(&mut fixture.checked)?.insert("representation".into(), wrong);
        assert!(fixture.verify().is_err());
    }
    Ok(())
}
