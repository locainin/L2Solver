//! Exercise the verifier independently of the resident Case builder

use super::*;
use serde_json::json;

#[path = "frames/transforms.rs"]
mod transforms;

#[test]
fn frame_links_beyond_legacy_case_capacity() -> io::Result<()> {
    let mut ledger = Ledger::default();
    ledger.begin(Some(vec![]))?;
    let mut node = Node {
        id: 1,
        kind: "custom_protocol_framing_receipt".into(),
        blob: None,
        ranges: vec![],
        details: json!({"input_node": 1}),
    };
    ledger.node(&node, None)?;
    let digest = l2_workbench::sha256(&[42]);
    node.kind = "custom_protocol_frame".into();
    node.blob = Some(format!("sha256:{digest}"));
    let end = u64::try_from(l2_workbench::evidence::MAX_NODES).map_err(io::Error::other)? + 9;
    for ordinal in 0..end {
        node.id = ordinal + 2;
        node.details = json!({
            "input_node":1, "frame_index":ordinal, "stream_start":ordinal,
            "stream_end":ordinal+1, "sha256":digest
        });
        ledger.node(&node, Some(1))?;
    }
    let mut edge = Edge {
        from: 1,
        to: 0,
        relation: "materialized".into(),
        status: EvidenceStatus::Observed,
        reason: "fixture".into(),
    };
    // Resolve later ordinals first, including a repeated reference to a spilled row
    for ordinal in (0..end).rev() {
        edge.to = ordinal + 2;
        ledger.edge(&edge)?;
        if ordinal == end - 1 {
            assert!(ledger.edge(&edge).is_err());
        }
    }
    ledger.finish(&mut Totals::default())
}

fn check_screened_rows(change: &str) -> io::Result<()> {
    let mut ledger = Ledger::default();
    let limited = matches!(
        change,
        "limited" | "zero" | "mixed" | "regions" | "both" | "empty_regions"
    );
    let bytes = b"a\nbb\n";
    let digest = l2_workbench::sha256(bytes);
    let mut node = Node {
        id: 1,
        kind: "tcp_byte_run".into(),
        ranges: vec![],
        blob: Some(format!("sha256:{digest}")),
        details: json!({}),
    };
    ledger.node(&node, Some(bytes.len()))?;
    node.kind = "custom_protocol_frame".into();
    for (ordinal, range) in [0..2, 2..5].into_iter().enumerate() {
        node.id += 1;
        let hash = l2_workbench::sha256(
            bytes
                .get(range.clone())
                .ok_or_else(|| invalid("missing row"))?,
        );
        node.blob = Some(format!("sha256:{hash}"));
        node.details = json!({"input_node":1,"sha256":hash,
            "frame_index":if change=="ordinal"{0}else{ordinal},
            "stream_start":range.start,"stream_end":range.end,
            "content_negative":ordinal==0 || change=="count"
        });
        if limited && (ordinal == 1 || change == "mixed") {
            add_region_limit(&mut node, change)?;
        }
        ledger.node(&node, Some(range.len()))?;
    }
    node.id = 4;
    node.kind = "custom_protocol_framing_receipt".into();
    node.blob = None;
    node.details = json!({"input_node":1,"input_length":bytes.len(),"input_sha256":if change == "digest" {"wrong"}else{digest.as_str()},
        "frame_count":2,"framing_rule":{"kind":"delimiter","byte":10},
        "selection_basis":{"kind":"discovered","report_node":7},
        "trailing":null,"status":"complete",
        "content_screen":{"version":1,"content_negative":1,"forwarded":usize::from(!limited),"inconclusive":usize::from(limited),"work_bytes":2345}
    });
    ledger.node(&node, None)?;
    for (from, to, relation) in [
        (1, 4, "framing_tested_by"),
        (7, 4, "framing_rule_selected_from"),
        (4, 2, "materialized"),
        (4, 3, "materialized"),
    ] {
        if (change == "partial" && to == 3) || (change == "origin" && from == 1) {
            continue;
        }
        ledger.edge(&Edge {
            from,
            to,
            relation: relation.into(),
            status: EvidenceStatus::Observed,
            reason: "test".into(),
        })?;
    }
    let mut totals = Totals::default();
    ledger.finish(&mut totals)?;
    totals.check((0, u64::from(limited)), 0)
}
#[test]
fn screened_row_receipts_require_exact_source_sequence_and_dispositions() -> io::Result<()> {
    check_screened_rows("valid")?;
    check_screened_rows("limited")?;
    check_screened_rows("regions")?;
    check_screened_rows("both")?;
    for change in [
        "ordinal",
        "count",
        "partial",
        "digest",
        "origin",
        "zero",
        "mixed",
        "empty_regions",
    ] {
        assert!(check_screened_rows(change).is_err(), "{change}");
    }
    Ok(())
}

fn add_region_limit(node: &mut Node, change: &str) -> io::Result<()> {
    let fields = node
        .details
        .as_object_mut()
        .ok_or_else(|| invalid("frame"))?;
    if !matches!(change, "regions" | "empty_regions") {
        fields.insert(
            "omitted_region_bytes".into(),
            json!(if change == "zero" { 0 } else { 2 }),
        );
    }
    if matches!(change, "regions" | "both" | "empty_regions") {
        fields.insert(
            "omitted_regions".into(),
            json!(if change == "empty_regions" { 0 } else { 7 }),
        );
    }
    Ok(())
}

#[test]
fn decoded_pages_require_decoder_and_source_witnesses() -> io::Result<()> {
    check_decoded_page("valid")?;
    for change in [
        "failed",
        "source",
        "receipt",
        "link",
        "digest",
        "range",
        "decoder_output",
        "produced",
    ] {
        assert!(check_decoded_page(change).is_err(), "{change}");
    }
    Ok(())
}

fn decoded_page(change: &str, bytes: &[u8], blocked: Vec<BlockedFrame>) -> io::Result<Ledger> {
    decoded_partition(change, bytes, blocked, 1, 0)
}

fn decoded_partition(
    change: &str,
    bytes: &[u8],
    blocked: Vec<BlockedFrame>,
    width: usize,
    prefix: usize,
) -> io::Result<Ledger> {
    let mut ledger = Ledger::default();
    ledger.begin(Some(blocked))?;
    let length = bytes.len();
    let digest = l2_workbench::sha256(bytes);
    let mut node = Node {
        id: 1,
        kind: "tcp_byte_run".into(),
        blob: Some(format!("sha256:{}", l2_workbench::sha256(b"compressed"))),
        ranges: vec![],
        details: json!({}),
    };
    ledger.node(&node, Some(10))?;
    node.id = 2;
    node.kind = "decoding_receipt".into();
    node.details = json!({"operation_completed":change!="failed","constraints_satisfied":true});
    node.blob = Some(format!("sha256:{}", l2_workbench::sha256(b"receipt")));
    ledger.node(&node, Some(7))?;
    node.id = 3;
    node.kind = "decoding_output".into();
    node.details = json!({"operation_completed":true,"constraints_satisfied":true});
    let raw = if change == "decoder_output" {
        l2_workbench::sha256(b"def")
    } else {
        digest.clone()
    };
    node.blob = Some(format!("sha256:{raw}"));
    ledger.node(&node, Some(length))?;
    node.id = 4;
    if change == "raw" {
        node.kind = "tcp_byte_run".into();
    }
    node.blob = Some(format!("sha256:{digest}"));
    node.details = json!({"source_input_node":if change=="source"{3}else{1},
        "shared_transform_receipt":if change=="receipt"{1}else{2}});
    if change == "range" {
        node.ranges.push(l2_workbench::evidence::SourceRange {
            source: "unrelated".into(),
            packet: Some(1),
            offset: 0,
            length: 3,
        });
    }
    ledger.node(&node, Some(length))?;
    node.ranges.clear();
    node.id = 5;
    node.kind = if width == 1 {
        "paged_framing_receipt"
    } else {
        "custom_protocol_framing_receipt"
    }
    .into();
    node.blob = None;
    let page_bytes = 4096 / width * width;
    node.details = json!({"input_node":4, "input_length":length, "input_sha256":if change=="digest"{"wrong"}else{&digest},
        "frame_width":width,"frame_count":length/width,"page_count":length.div_ceil(page_bytes),"individually_materialized":prefix,
        "record_eligibility":(width == 1).then_some("no_disjoint_identifier_and_sequence"),
        "framing_rule":{"kind":"fixed_size","bytes":width},"status":"complete","trailing":null});
    ledger.node(&node, None)?;
    node.kind = "framing_evidence_page".into();
    for (index, page) in bytes.chunks(page_bytes).enumerate() {
        node.id += 1;
        let start = index * page_bytes;
        node.details = json!({"version":1,"input_node":4,"first_frame":start/width,"frame_count":page.len()/width,
            "stream_start":start,"stream_end":start+page.len(),"sha256":l2_workbench::sha256(page)});
        ledger.node(&node, None)?;
    }
    Ok(ledger)
}

fn check_decoded_page(change: &str) -> io::Result<()> {
    let mut ledger = decoded_page(change, b"abc", vec![])?;
    let node = Node {
        id: 7,
        kind: "framing_analysis".into(),
        blob: None,
        ranges: vec![],
        details: json!({"version":1,"input_node":4,"receipt_node":5,"first_frame":0,
        "end_frame":3,"frame_width":1,"content_negative":3,"inconclusive":0,
        "scheduled_children":0,"transform_discovery":true}),
    };
    ledger.node(&node, None)?;
    decoded_links(&mut ledger, change)?;
    ledger.edge(&Edge {
        from: 7,
        to: 5,
        relation: "analyzed_frames".into(),
        status: EvidenceStatus::Observed,
        reason: "test".into(),
    })?;
    ledger.finish(&mut Totals::default())
}

fn decoded_links(ledger: &mut Ledger, change: &str) -> io::Result<()> {
    for (from, to, relation) in [
        (1, 2, "tested_by"),
        (2, 3, "produced"),
        (2, 4, "produced"),
        (4, 2, "derived_from"),
        (4, 1, "derived_from"),
        (4, 5, "framing_tested_by"),
        (5, 6, "indexed_frames"),
    ] {
        if (change == "link" && from == 4 && to == 1)
            || (change == "produced" && from == 2 && to == 4)
        {
            continue;
        }
        ledger.edge(&Edge {
            from,
            to,
            relation: relation.into(),
            status: EvidenceStatus::Observed,
            reason: "test".into(),
        })?;
    }
    Ok(())
}

#[test]
fn grouped_negatives_require_exact_decoder_origins() -> io::Result<()> {
    for change in [
        "",
        "missing",
        "extra",
        "count",
        "digest",
        "wrong_kind",
        "odd_pairs",
        "pairs",
        "bad_pair_count",
        "removed_pairs",
    ] {
        let pairs = change.contains("pair");
        let data: &[u8] = if pairs && change != "odd_pairs" {
            b"abcd"
        } else {
            b"abc"
        };
        let mut ledger = decoded_page("", data, vec![])?;
        let digest = grouped_digest(data, pairs);
        let pair_frames = (pairs && change != "removed_pairs")
            .then_some(data.len() / 2 + usize::from(change == "bad_pair_count"));
        let mut node = Node {
            id: 7,
            kind: "framing_analysis".into(),
            blob: None,
            ranges: vec![],
            details: json!({"version":1,"input_node":4,"receipt_node":5,"first_frame":0,
                "end_frame":data.len(),"frame_width":1,"content_negative":data.len(),"inconclusive":0,
                "scheduled_children":0,"transform_discovery":true}),
        };
        ledger.node(&node, None)?;
        node.id = 8;
        node.kind = "recovery_framing_discovery_report".into();
        node.blob = Some(format!("sha256:{}", l2_workbench::sha256(b"report")));
        node.details = json!({"input_run_count":1,"single_byte_negatives":{
            "runs":1,"frames":data.len()+usize::from(change=="count"), "pair_frames":pair_frames,
            "origins_sha256":if change=="digest"{"bad"}else{&digest}}});
        let result = (|| -> io::Result<()> {
            ledger.node(&node, Some(6))?;
            decoded_links(&mut ledger, "")?;
            ledger.edge(&Edge {
                from: 7,
                to: 5,
                relation: "analyzed_frames".into(),
                status: EvidenceStatus::Observed,
                reason: "test".into(),
            })?;
            let edge = Edge {
                from: 8,
                to: if change == "wrong_kind" { 1 } else { 4 },
                relation: "recovery_result".into(),
                status: EvidenceStatus::Hypothesis,
                reason: "test".into(),
            };
            if change != "missing" {
                ledger.edge(&edge)?;
            }
            if change == "extra" {
                ledger.edge(&edge)?;
            }
            let mut totals = Totals::default();
            ledger.finish(&mut totals)?;
            let expected = if change == "pairs" { 6 } else { 3 };
            totals.check_grouped(expected, 48)?;
            // Early stage 47 packages include the proof but no aggregate count
            totals.check_grouped(0, 47)?;
            assert!(totals.check_grouped(0, 48).is_err());
            assert!(totals.check_grouped(expected + 1, 48).is_err());
            Ok(())
        })();
        assert_eq!(
            result.is_ok(),
            matches!(change, "" | "pairs"),
            "{change} {result:?}"
        );
    }
    Ok(())
}

// Reconstruct the commitment directly from decoder 4 and the known bytes
fn grouped_digest(data: &[u8], pairs: bool) -> String {
    let mut bytes = Vec::new();
    if pairs {
        bytes.extend_from_slice(l2_workbench::sha256(b"fixed-size 1 and 2").as_bytes());
    }
    bytes.extend_from_slice(&4_u64.to_be_bytes());
    bytes.extend_from_slice(&(data.len() as u64).to_be_bytes());
    bytes.extend_from_slice(l2_workbench::sha256(data).as_bytes());
    l2_workbench::sha256(&bytes)
}

#[test]
fn native_tar_checks_member_bounds_and_links() -> io::Result<()> {
    for change in [
        "",
        "missing",
        "offset",
        "length",
        "count",
        "link",
        "digest",
        "duplicate",
    ] {
        let data = [0u8; 2048];
        let mut ledger = decoded_page("", &data, vec![])?;
        let mut receipt = Node {
            id: 7,
            kind: "tar_framing_receipt".into(),
            ranges: vec![],
            blob: Some(format!("sha256:{}", l2_workbench::sha256(&data))),
            details: json!({"version":1,"input_node":4,"input_length":2048,"regular_files":if change=="count"{2}else{1},
                "framing":"posix_ustar","generic_framing":"excluded_by_fast_native_archive_policy"}),
        };
        if change == "digest" {
            receipt.blob = Some(format!("sha256:{}", l2_workbench::sha256(b"other")));
        }
        let file = Node {
            id: 8,
            kind: "tar_member".into(),
            ranges: vec![],
            blob: Some(format!("sha256:{}", l2_workbench::sha256(b"ok"))),
            details: json!({"receipt_node":7,"header_offset":0,"name":"file","member_index":0,
                "data_offset":if change=="offset"{1024}else{512},"length":if change=="length"{3}else{2}}),
        };
        let result = (|| -> io::Result<()> {
            ledger.node(&receipt, Some(2048))?;
            ledger.node(&file, Some(2))?;
            let edge = |from, to| Edge {
                from,
                to,
                relation: "derived_from".into(),
                status: EvidenceStatus::Observed,
                reason: "fixture".into(),
            };
            ledger.edge(&edge(7, 4))?;
            if change != "missing" {
                ledger.edge(&edge(8, if change == "link" { 4 } else { 7 }))?;
            }
            if change == "duplicate" {
                ledger.edge(&edge(8, 7))?;
            }
            ledger.tar.finish()
        })();
        assert_eq!(result.is_ok(), change.is_empty(), "{change}: {result:?}");
    }
    Ok(())
}
