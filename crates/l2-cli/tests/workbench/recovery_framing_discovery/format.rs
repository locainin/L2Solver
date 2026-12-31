use super::*;
use l2_workbench::protocol::{ByteRunSample, bootstrap_framing_with_limits};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn fixture() -> (FramingDiscoveryContext, FramingInput) {
    let context = FramingDiscoveryContext {
        source_id: "src-1".to_owned(),
        scope: "scope-a".to_owned(),
        endpoint_pair: "10.0.0.1:80<->10.0.0.2:1234".to_owned(),
        direction: Direction::FirstToSecond,
        native_http_coverage_receipts: vec![NativeHttpCoverageReceipt {
            input_run_node_id: 10,
            application_checks_node_id: 11,
            message_candidate_node_ids: vec![12, 13],
            fully_covers_observed_run: false,
        }],
        inputs: Vec::new(),
        parents: Vec::new(),
        ancestry_id: Some("anc-42".to_owned()),
    };
    let run = FramingInput {
        source_id: "src-1".to_owned(),
        node_id: 10,
        blob_id: "sha256:00".to_owned(),
        context: MessageContext {
            source: "src-1".to_owned(),
            scope: "scope-a".to_owned(),
            session: 1,
            direction: Direction::FirstToSecond,
        },
        direction_node_id: 2,
        direction_contains_status: EvidenceStatus::Observed,
        episode_node_id: 1,
        episode_contains_status: EvidenceStatus::Observed,
        session_order: 0,
        stream_offset: 0,
        byte_length: 16,
        start_known: true,
        end_observed: true,
    };
    (context, run)
}

#[test]
fn framing_reports_preserve_canonical_bytes_and_omissions() -> TestResult {
    let (context, run) = fixture();
    let bs = bootstrap_framing_with_limits(
        &[ByteRunSample {
            sample: run.node_id,
            context: Some(run.context.clone()),
            bytes: b"\x04ab|\x04cd|\x04ef|\x04gh|",
        }],
        ProtocolLimits::default(),
    )?;
    let render = |limit| {
        build_bounded_framing_report(
            &context,
            std::slice::from_ref(&run),
            1024,
            ProtocolLimits::default(),
            Some(&bs),
            limit,
        )
    };
    let (bytes, truncated) = render(1024 * 1024)?;
    assert!(!truncated);
    let full: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(bytes, serde_json::to_vec(&full)?);
    assert_eq!(full.get("bootstrap"), Some(&json!(bs)));
    assert_eq!(
        full.get("protocol_limits"),
        Some(&json!(ProtocolLimits::default()))
    );
    assert_eq!(
        full.pointer("/unknown_wire_relational_scope/native_http_coverage_receipts"),
        Some(&json!(context.native_http_coverage_receipts))
    );
    assert_eq!(
        full.pointer("/input_runs/0/context"),
        Some(&json!(run.context))
    );
    assert_eq!(
        full.pointer("/input_generation/ancestry_id"),
        Some(&json!("anc-42"))
    );

    // Each tier must fit at its exact boundary and degrade only one byte below it
    let full_len = bytes.len();
    assert_eq!(render(full_len)?, (bytes, false));
    let (compact_bytes, truncated) = render(full_len - 1)?;
    assert!(truncated);
    let compact: Value = serde_json::from_slice(&compact_bytes)?;
    let compact_len = compact_bytes.len();
    assert_eq!(render(compact_len)?, (compact_bytes, true));
    let (min_bytes, truncated) = render(compact_len - 1)?;
    assert!(truncated);
    let minimal: Value = serde_json::from_slice(&min_bytes)?;
    for partial in [&compact, &minimal] {
        for field in [
            "cohort",
            "source_id",
            "case_scope",
            "unknown_wire_relational_scope",
            "work_bound_bytes",
        ] {
            assert_eq!(partial.get(field), full.get(field), "{field}");
        }
        assert_eq!(partial.get("input_run_details_omitted"), Some(&json!(1)));
        assert!(partial.get("input_runs").is_none());
    }
    let min_len = min_bytes.len();
    assert_eq!(render(min_len)?, (min_bytes, true));
    assert!(render(min_len - 1).is_err());
    check_omissions(&compact, &minimal, &bs)
}

fn check_omissions(compact: &Value, minimal: &Value, bs: &FramingBootstrapReport) -> TestResult {
    let summary = compact.get("bootstrap_summary").ok_or("summary")?;
    let run_count = bs.discovery.len() + bs.holdout.len();
    let sample_count = bs.discovery_samples.len() + bs.holdout_samples.len();
    for (key, expected) in [
        ("hypotheses_omitted", json!(bs.hypotheses.len())),
        ("boundary_details_omitted", json!(run_count)),
        ("sample_ids_omitted", json!(sample_count)),
        ("limitations_omitted", json!(bs.limitations.len())),
        ("prefix_offset_limit", json!(bs.prefix_offset_limit)),
    ] {
        assert_eq!(summary.get(key), Some(&expected), "compact.{key}");
    }

    for (key, expected) in [
        ("protocol_limits_omitted", json!(true)),
        ("bootstrap_details_omitted", json!(true)),
        ("bootstrap_prefix_offset_limit_omitted", json!(true)),
        ("bootstrap_hypotheses_omitted", json!(bs.hypotheses.len())),
        ("bootstrap_run_details_omitted", json!(run_count)),
        ("bootstrap_sample_ids_omitted", json!(sample_count)),
        ("bootstrap_limitations_omitted", json!(bs.limitations.len())),
    ] {
        assert_eq!(minimal.get(key), Some(&expected), "minimal.{key}");
    }
    Ok(())
}
