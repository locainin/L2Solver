use super::{TestResult, bytes_node, edge, node};
use super::{canonical, decode_bytes, decode_v, encode_case, parse_records, replace};
use l2_workbench::evidence::{
    Case,
    EvidenceStatus::{self, Hypothesis, Observed},
    MAX_EDGES, PublishedEvidenceLimits,
};
use serde_json::{Value, json};

const VERSION: u32 = super::V;

fn add_edge(
    case: &mut Case,
    from: u64,
    to: u64,
    status: EvidenceStatus,
    reason: &str,
) -> TestResult {
    case.add_edge(edge(from, to, "derived_from", status, reason))?;
    Ok(())
}

fn fixture() -> TestResult<Case> {
    let mut case = Case::new();
    for _ in 0..12 {
        node(&mut case, "candidate", json!({}))?;
    }
    // Runs vary each endpoint independently and keep repeated edges in order
    for target in 2..=5 {
        add_edge(&mut case, 1, target, Observed, "first")?;
    }
    for source in (6..=8).rev() {
        add_edge(&mut case, source, 1, Observed, "second")?;
    }
    for d in 0..4 {
        add_edge(&mut case, 2 + d, 4 + d, Hypothesis, "third")?;
    }
    for _ in 0..3 {
        add_edge(&mut case, 10, 10, Observed, "duplicate")?;
    }
    for target in (7..=9).rev() {
        add_edge(&mut case, 2, target, Observed, "descending target")?;
    }
    for d in 0..3 {
        add_edge(&mut case, 4 + d, 10 - d, Observed, "opposite directions")?;
    }
    // Different statuses and reasons split runs even when endpoints are consecutive
    for (from, to, status, reason) in [
        (1, 6, Observed, "split"),
        (1, 7, Hypothesis, "split"),
        (1, 8, Hypothesis, "other"),
        (3, 1, Observed, "short"),
        (3, 2, Observed, "short"),
    ] {
        add_edge(&mut case, from, to, status, reason)?;
    }
    Ok(case)
}

fn scope() -> Value {
    json!({"kind":"test"})
}

#[test]
fn edge_runs_preserve_canonical_bytes_order_status_and_reasons() -> TestResult {
    let case = fixture()?;
    let (_, expected) = canonical(&case, &scope(), 1)?;
    let (_, output) = encode_case(&case, &scope(), 1)?;
    let records = parse_records(&output)?;
    assert_eq!(
        records.first().and_then(|r| r.pointer("/value/version")),
        Some(&json!(VERSION))
    );
    let runs: Vec<_> = records
        .iter()
        .filter(|r| r.get("record") == Some(&json!("edge_run")))
        .collect();
    let steps = [(0, 1), (-1, 0), (1, 1), (0, 0), (0, -1), (1, -1)];
    assert_eq!(runs.len(), steps.len());
    for (run, (from_step, to_step)) in runs.iter().zip(steps) {
        assert_eq!(
            (run.pointer("/value/2"), run.pointer("/value/3")),
            (Some(&json!(from_step)), Some(&json!(to_step)))
        );
    }
    assert_eq!(
        records
            .iter()
            .filter(|r| r.get("record") == Some(&json!("edge")))
            .count(),
        5
    );
    assert_eq!(decode_v(VERSION, &output)?, expected);
    let legacy = replace(&output, "header", "/value/version", json!(6))?;
    assert_eq!(decode_v(6, &legacy)?, expected);
    let oversized = replace(
        &legacy,
        "header",
        "/value/counts/edges",
        json!(MAX_EDGES + 1),
    )?;
    let error = decode_v(6, &oversized)
        .err()
        .ok_or("v6 accepted an oversized header")?;
    assert!(error.to_string().contains("invalid evidence header"));
    Ok(())
}

fn assert_bad_edge_runs(
    output: &[u8],
    cases: &[(&str, &str, serde_json::Value, &str)],
) -> TestResult {
    for (kind, ptr, val, expected) in cases {
        let changed = replace(output, kind, ptr, val.clone())?;
        let err = decode_v(VERSION, &changed)
            .err()
            .ok_or("invalid edge run was accepted")?;
        assert!(
            err.to_string().contains(expected),
            "unexpected error: {err}"
        );
    }
    Ok(())
}

#[test]
fn edge_runs_reject_bad_steps_lengths_endpoints_dictionary_refs_and_counts() -> TestResult {
    let (_, output) = encode_case(&fixture()?, &scope(), 1)?;
    let bad_run = "invalid evidence edge run";
    let bad_ep = "invalid evidence edge run endpoint";
    let missing_dict = "missing evidence dictionary reference";
    let over_count = "edge run exceeds declared edge count";
    assert_bad_edge_runs(
        &output,
        &[
            ("edge_run", "/value/2", json!(2), bad_run),
            ("edge_run", "/value/3", json!(-2), bad_run),
            ("edge_run", "/value/4", json!(0), bad_run),
            ("edge_run", "/value/4", json!(2), bad_run),
            ("edge_run", "/value/4", json!(MAX_EDGES), over_count),
            ("edge_run", "/value/0", json!(0), "missing edge endpoint"),
            (
                "edge_run",
                "/value/1",
                json!(u64::MAX),
                "missing edge endpoint",
            ),
            ("edge_run", "/value/3", json!(-1), bad_ep),
            ("edge_run", "/value/4", json!(25), bad_ep),
            ("edge_run", "/value/5", json!(999_999), missing_dict),
            ("edge_run", "/value/7", json!(999_999), missing_dict),
            ("header", "/value/counts/edges", json!(1), over_count),
        ],
    )?;
    let excessive = replace(
        &output,
        "header",
        "/value/counts/edges",
        json!(MAX_EDGES + 1),
    )?;
    assert!(decode_v(VERSION, &excessive).is_err());
    Ok(())
}

#[test]
fn edge_runs_obey_expanded_output_limit_and_version_five_compat() -> TestResult {
    let mut repeated = Case::new();
    let id = node(&mut repeated, "candidate", json!({}))?;
    for _ in 0..500 {
        add_edge(&mut repeated, id, id, Observed, "repeated")?;
    }
    let (_, output) = encode_case(&repeated, &scope(), 1)?;
    let (_, expanded) = canonical(&repeated, &scope(), 1)?;
    assert!(expanded.len() > output.len());
    let limit = PublishedEvidenceLimits::new(u64::try_from(output.len())?, 100_000);
    assert!(decode_bytes(VERSION, &output, limit).is_err());

    let (_, run_output) = encode_case(&fixture()?, &scope(), 1)?;
    let old_runs = replace(&run_output, "header", "/value/version", json!(5))?;
    let err = decode_v(5, &old_runs)
        .err()
        .ok_or("v5 accepted a v6 edge run")?;
    assert!(err.to_string().contains("edge run requires version six"));

    let mut legacy = Case::new();
    let bytes = b"shared legacy bytes";
    bytes_node(
        &mut legacy,
        "candidate",
        bytes,
        json!({"sha256":l2_workbench::sha256(bytes)}),
    )?;
    let (_, expected) = canonical(&legacy, &scope(), 1)?;
    let (_, encoded_legacy) = encode_case(&legacy, &scope(), 1)?;
    let v5 = replace(&encoded_legacy, "header", "/value/version", json!(5))?;
    assert_eq!(decode_v(5, &v5)?, expected);
    Ok(())
}

#[test]
fn oversized_duplicate_run_cannot_claim_grouped_capacity() -> TestResult {
    let mut case = Case::new();
    let id = node(&mut case, "observation", Value::Null)?;
    for _ in 0..3 {
        add_edge(&mut case, id, id, Observed, "duplicate")?;
    }
    let (_, encoded) = encode_case(&case, &scope(), 1)?;
    let count = MAX_EDGES + 1;
    let expanded = replace(&encoded, "header", "/value/counts/edges", json!(count))?;
    let expanded = replace(&expanded, "edge_run", "/value/4", json!(count))?;
    let limits = PublishedEvidenceLimits::new(64 << 20, 1 << 20);
    let error = decode_bytes(VERSION, &expanded, limits)
        .err()
        .ok_or("oversized page was accepted")?;
    assert!(error.to_string().contains("invalid evidence edge run"));
    let expanded = replace(&expanded, "header", "/value/version", json!(7))?;
    let error = decode_bytes(7, &expanded, limits)
        .err()
        .ok_or("oversized duplicate run was accepted")?;
    assert!(error.to_string().contains("edge group limit"), "{error}");
    let too_many = l2_workbench::evidence::MAX_LOGICAL_EDGES + 1;
    let expanded = replace(&expanded, "header", "/value/counts/edges", json!(too_many))?;
    let error = decode_v(7, &expanded)
        .err()
        .ok_or("oversized header was accepted")?;
    assert!(error.to_string().contains("invalid evidence header"));
    Ok(())
}

#[test]
fn visitor_expands_runs_and_marks_only_verified_case_ends() -> TestResult {
    use l2_workbench::evidence::{PublishedEvent, visit_published_evidence};
    use std::io;

    let case = fixture()?;
    let (_, bytes) = encode_case(&case, &scope(), 1)?;
    let forged = replace(
        &bytes,
        "header",
        "/value/case_id",
        json!(format!("case-{}", "0".repeat(64))),
    )?;
    let mut stream = bytes.clone();
    stream.extend(replace(&forged, "header", "/value/ordinal", json!(2))?);
    let mut completed = 0;
    let mut edges = Vec::new();
    let result =
        visit_published_evidence(VERSION, stream.as_slice(), super::DEFAULT_LIMITS, |event| {
            match event {
                PublishedEvent::Edge(edge) => edges.push((edge.from, edge.to)),
                PublishedEvent::End => {
                    completed += 1;
                    assert_eq!(edges.len(), 25);
                    assert_eq!(
                        edges.get(..4),
                        Some([(1, 2), (1, 3), (1, 4), (1, 5)].as_slice())
                    );
                    edges.clear();
                }
                _ => {}
            }
            Ok(())
        });
    assert!(result.is_err());
    assert_eq!(completed, 1);
    assert_eq!(
        edges.len(),
        25,
        "the forged Case fails at identity validation"
    );

    let result = visit_published_evidence(VERSION, bytes.as_slice(), super::DEFAULT_LIMITS, |_| {
        Err(io::Error::other("cancelled"))
    });
    assert_eq!(
        result.err().ok_or("callback failure ignored")?.to_string(),
        "cancelled"
    );
    Ok(())
}
