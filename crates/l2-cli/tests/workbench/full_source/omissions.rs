use super::*;

#[test]
fn reports_skipped_tcp_records_in_flow_coverage() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let capture_path = temporary.path().join("omitted-tcp-records.pcap");
    let mut capture = pcap_header();
    for (number, sequence, flags, payload) in [
        (0_u32, 100_u32, 0x02_u8, b"".as_slice()),
        (1, 101, 0x18, b"progress".as_slice()),
        (2, 900, 0x02, b"".as_slice()),
    ] {
        append_record(&mut capture, number, &tcp_frame(sequence, flags, payload)?)?;
    }
    fs::write(&capture_path, capture)?;
    let limits = Limits {
        sessions: 1,
        ..Limits::default()
    };

    let coverage = acquire_full_source(&capture_path, limits, |analysis| {
        assert_eq!(
            analysis
                .coverage
                .reconstruction_omissions
                .omitted_tcp_records,
            1
        );
        assert_eq!(
            analysis.coverage.reconstruction_omissions.omitted_fragments,
            0
        );
        assert_eq!(
            analysis
                .coverage
                .reconstruction_omissions
                .omitted_sequence_ranges,
            0
        );
        assert_eq!(
            analysis
                .coverage
                .reconstruction_omissions
                .omitted_state_observations,
            0
        );
        Ok(())
    })?;

    assert_eq!(coverage.analysis.flows, 1);
    assert_eq!(coverage.analysis.reconstruction_omission_flows, 1);
    assert_eq!(coverage.analysis.omitted_tcp_records, 1);
    assert_eq!(coverage.analysis.omitted_fragments, 0);
    assert_eq!(coverage.analysis.omitted_sequence_ranges, 0);
    assert_eq!(coverage.analysis.omitted_state_observations, 0);
    Ok(())
}

#[test]
fn reads_reconstruction_and_tcp_range_omissions_from_case() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    case.add_node(
        "capture_summary",
        None,
        Vec::new(),
        serde_json::json!({
            "omitted_fragments": 2,
            "omitted_tcp_records": 3,
            "omitted_sequence_ranges": 5,
            "omitted_state_observations": 7,
            "omitted_tcp_bytes": 23,
            "omitted_tcp_observations": 11,
            "omitted_fragment_bytes": 13,
            "omitted_fragment_observations": 2,
            "unmeasured_omitted_ranges": 4
        }),
    )?;

    let omissions = super::super::reconstruction_case_omissions(&case)?;
    assert_case_omission_values(omissions);

    let flow_coverage = super::super::PerFlowCoverage {
        selected_records: 1,
        retained_records: 1,
        omitted_records: 0,
        retention_limits: Vec::new(),
        reconstruction_omissions: omissions,
        complete: false,
    };
    let mut flow_totals = super::super::FlowAnalysisCoverage::default();
    super::super::add_flow_coverage(&mut flow_totals, &flow_coverage)?;
    assert_flow_omission_totals(&flow_totals);

    let mut cohort_totals = super::super::ReconstructionOmissionCoverage::default();
    cohort_totals.record(omissions)?;
    assert_cohort_omission_totals(cohort_totals);
    Ok(())
}

fn assert_case_omission_values(omissions: super::super::ReconstructionCaseOmissions) {
    assert_eq!(omissions.omitted_fragments, 2);
    assert_eq!(omissions.omitted_tcp_records, 3);
    assert_eq!(omissions.omitted_sequence_ranges, 5);
    assert_eq!(omissions.omitted_state_observations, 7);
    assert_eq!(omissions.omitted_tcp_bytes, 23);
    assert_eq!(omissions.omitted_tcp_observations, 11);
    assert_eq!(omissions.omitted_fragment_bytes, 13);
    assert_eq!(omissions.omitted_fragment_observations, 2);
    assert_eq!(omissions.unmeasured_omitted_ranges, 4);
}

fn assert_flow_omission_totals(coverage: &super::super::FlowAnalysisCoverage) {
    assert_eq!(coverage.reconstruction_omission_flows, 1);
    assert_eq!(coverage.omitted_tcp_records, 3);
    assert_eq!(coverage.omitted_fragments, 2);
    assert_eq!(coverage.omitted_sequence_ranges, 5);
    assert_eq!(coverage.omitted_state_observations, 7);
    assert_eq!(coverage.omitted_tcp_bytes, 23);
    assert_eq!(coverage.omitted_tcp_observations, 11);
    assert_eq!(coverage.omitted_fragment_bytes, 13);
    assert_eq!(coverage.omitted_fragment_observations, 2);
    assert_eq!(coverage.unmeasured_omitted_ranges, 4);
}

fn assert_cohort_omission_totals(coverage: super::super::ReconstructionOmissionCoverage) {
    assert_eq!(coverage.cases, 1);
    assert_eq!(coverage.cases_with_omissions, 1);
    assert_eq!(coverage.omitted_tcp_records, 3);
    assert_eq!(coverage.omitted_fragments, 2);
    assert_eq!(coverage.omitted_sequence_ranges, 5);
    assert_eq!(coverage.omitted_state_observations, 7);
    assert_eq!(coverage.omitted_tcp_bytes, 23);
    assert_eq!(coverage.omitted_tcp_observations, 11);
    assert_eq!(coverage.omitted_fragment_bytes, 13);
    assert_eq!(coverage.omitted_fragment_observations, 2);
    assert_eq!(coverage.unmeasured_omitted_ranges, 4);
}

#[test]
fn reports_each_retention_ceiling_that_omits_a_same_flow_late_http_object()
-> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let body = b"late artifact bytes";
    let capture = capture_with_late_http(0, body)?;
    let request_header = format!(
        "POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let mut request_payload = request_header.into_bytes();
    request_payload.extend_from_slice(body);
    let second_frame_bytes = u64::try_from(tcp_frame(101, 0x18, &request_payload)?.len())?;
    let cases = [
        (
            "frames",
            l2_workbench::reconstruction::RecordRetentionLimit::Frames,
            Limits {
                frames: 1,
                ..Limits::default()
            },
        ),
        (
            "bytes",
            l2_workbench::reconstruction::RecordRetentionLimit::Bytes,
            Limits {
                bytes: usize::try_from(second_frame_bytes)?,
                ..Limits::default()
            },
        ),
        (
            "units",
            l2_workbench::reconstruction::RecordRetentionLimit::Units,
            Limits {
                units: 1,
                ..Limits::default()
            },
        ),
    ];

    for (name, expected_limit, limits) in cases {
        let analysis =
            analyze_late_http_with_limit(&temporary, name, &capture, body, expected_limit, limits)?;
        assert_eq!(analysis.selection_truncated_flows, 1);
        assert_eq!(analysis.frame_limited_flows, u64::from(name == "frames"));
        assert_eq!(analysis.byte_limited_flows, u64::from(name == "bytes"));
        assert_eq!(analysis.unit_limited_flows, u64::from(name == "units"));
    }
    Ok(())
}

fn analyze_late_http_with_limit(
    temporary: &tempfile::TempDir,
    name: &str,
    capture: &[u8],
    body: &[u8],
    expected_limit: l2_workbench::reconstruction::RecordRetentionLimit,
    limits: Limits,
) -> Result<super::super::FlowAnalysisCoverage, Box<dyn Error>> {
    let capture_path = temporary.path().join(format!("late-http-{name}.pcap"));
    fs::write(&capture_path, capture)?;
    let coverage = acquire_full_source(&capture_path, limits, |analysis| {
        assert_eq!(analysis.flow.packets, 2);
        assert_eq!(analysis.coverage.selected_records, 2);
        assert_eq!(analysis.coverage.retained_records, 1);
        assert_eq!(analysis.coverage.omitted_records, 1);
        assert_eq!(analysis.coverage.retention_limits, [expected_limit]);
        assert_eq!(
            analysis
                .coverage
                .reconstruction_omissions
                .omitted_sequence_ranges,
            0
        );
        assert!(!analysis.coverage.complete);
        assert!(find_http_body(&analysis.result.case, body)?.is_none());
        let selection = analysis
            .result
            .case
            .nodes()
            .iter()
            .find(|node| node.kind == "index_flow_selection")
            .ok_or("flow selection receipt is missing")?;
        assert_eq!(
            selection.details.get("selected_records"),
            Some(&serde_json::json!(2))
        );
        assert_eq!(
            selection.details.get("retained_input_records"),
            Some(&serde_json::json!(1))
        );
        assert_eq!(
            selection.details.get("omitted_records"),
            Some(&serde_json::json!(1))
        );
        assert_eq!(
            selection.details.get("retention_status"),
            Some(&serde_json::json!("resource_truncated_prefix"))
        );
        assert_eq!(
            selection.details.get("retention_limits"),
            Some(&serde_json::json!([name]))
        );
        Ok(())
    })?;

    assert_eq!(coverage.source.bytes, u64::try_from(capture.len())?);
    assert_eq!(coverage.analysis.flows, 1);
    assert_eq!(coverage.analysis.incomplete_flows, 1);
    assert_eq!(coverage.analysis.selected_flow_records, 2);
    assert_eq!(coverage.analysis.retained_flow_records, 1);
    assert_eq!(coverage.analysis.omitted_flow_records, 1);
    Ok(coverage.analysis)
}

#[test]
fn reports_tcp_range_omissions_separately_from_selected_record_truncation()
-> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let capture_path = temporary.path().join("late-http-range-omission.pcap");
    let body = b"late artifact bytes";
    let capture = capture_with_late_http(0, body)?;
    fs::write(&capture_path, &capture)?;
    let limits = Limits {
        range_observations: 1,
        ..Limits::default()
    };
    let request_header = format!(
        "POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let expected_omitted_tcp_bytes = u64::try_from(request_header.len() + body.len())?;

    let coverage = acquire_full_source(&capture_path, limits, |analysis| {
        assert_eq!(analysis.coverage.selected_records, 2);
        assert_eq!(analysis.coverage.retained_records, 2);
        assert_eq!(analysis.coverage.omitted_records, 0);
        assert_eq!(analysis.coverage.retention_limits.len(), 0);
        assert_eq!(
            analysis
                .coverage
                .reconstruction_omissions
                .omitted_sequence_ranges,
            1
        );
        assert_eq!(
            analysis.coverage.reconstruction_omissions.omitted_tcp_bytes,
            expected_omitted_tcp_bytes
        );
        assert_eq!(
            analysis
                .coverage
                .reconstruction_omissions
                .omitted_tcp_observations,
            1
        );
        assert!(!analysis.coverage.complete);
        assert!(find_http_body(&analysis.result.case, body)?.is_none());
        let selection = analysis
            .result
            .case
            .nodes()
            .iter()
            .find(|node| node.kind == "index_flow_selection")
            .ok_or("flow selection receipt is missing")?;
        assert_eq!(
            selection.details.get("retention_status"),
            Some(&serde_json::json!("complete"))
        );
        assert_eq!(
            selection.details.get("retention_limits"),
            Some(&serde_json::json!([]))
        );
        Ok(())
    })?;

    assert_eq!(coverage.analysis.selection_truncated_flows, 0);
    assert_eq!(coverage.analysis.range_omission_flows, 1);
    assert_eq!(coverage.analysis.omitted_sequence_ranges, 1);
    assert_eq!(
        coverage.analysis.omitted_tcp_bytes,
        expected_omitted_tcp_bytes
    );
    assert_eq!(coverage.analysis.omitted_tcp_observations, 1);
    assert_eq!(coverage.analysis.omitted_flow_records, 0);
    Ok(())
}

#[test]
fn reports_rejected_tcp_range_extent_when_case_has_no_range_coverage() -> Result<(), Box<dyn Error>>
{
    let temporary = tempfile::tempdir()?;
    let capture_path = temporary.path().join("late-http-rejected-range.pcap");
    let body = b"range reservation omitted the complete stream";
    fs::write(&capture_path, capture_with_late_http(0, body)?)?;
    let limits = Limits {
        range_bytes: 1,
        ..Limits::default()
    };
    let request_header = format!(
        "POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let expected_omitted_tcp_bytes = u64::try_from(request_header.len() + body.len())?;

    let coverage = acquire_full_source(&capture_path, limits, |analysis| {
        let omissions = analysis.coverage.reconstruction_omissions;
        assert_eq!(omissions.omitted_sequence_ranges, 1);
        assert_eq!(omissions.omitted_tcp_bytes, expected_omitted_tcp_bytes);
        assert_eq!(omissions.omitted_tcp_observations, 0);
        assert_eq!(omissions.unmeasured_omitted_ranges, 1);
        assert!(analysis.result.case.nodes().iter().any(|node| {
            node.kind == "tcp_direction"
                && node
                    .details
                    .get("coverage")
                    .is_some_and(serde_json::Value::is_null)
        }));
        Ok(())
    })?;

    assert_eq!(
        coverage.analysis.omitted_tcp_bytes,
        expected_omitted_tcp_bytes
    );
    assert_eq!(coverage.analysis.omitted_tcp_observations, 0);
    assert_eq!(coverage.analysis.unmeasured_omitted_ranges, 1);
    Ok(())
}
