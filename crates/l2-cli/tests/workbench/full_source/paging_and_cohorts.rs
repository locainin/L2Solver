use super::*;

#[test]
fn late_png_is_recovered() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let capture_path = temporary.path().join("late-http.pcap");
    let filler_frame_count =
        Limits::default().bytes / usize::try_from(l2_pcap::MAX_FRAME_LENGTH)? + 1;
    let body = tiny_png()?;
    let capture = capture_with_late_http(filler_frame_count, &body)?;
    fs::write(&capture_path, &capture)?;
    assert!(capture.len() > Limits::default().bytes);

    let mut late_png_recognized = false;
    let coverage = acquire_full_source(&capture_path, Limits::default(), |analysis| {
        assert!(analysis.flow.first_packet > u32::try_from(filler_frame_count)?);
        let Some(body_node) = find_http_body(&analysis.result.case, &body)? else {
            return Ok(());
        };

        let mut case = analysis.result.case;
        assert_late_png_structure(&mut case, body_node, &body)?;
        late_png_recognized = true;
        Ok(())
    })?;

    assert!(late_png_recognized);
    assert_eq!(coverage.source.bytes, u64::try_from(capture.len())?);
    assert_eq!(
        coverage.source.packet_records,
        u64::try_from(filler_frame_count + 2)?
    );
    assert_eq!(
        coverage.source.packets_without_supported_transport,
        u64::try_from(filler_frame_count)?
    );
    assert_eq!(coverage.analysis.flows, 1);
    assert_eq!(coverage.analysis.complete_flows, 1);
    assert_eq!(coverage.analysis.omitted_flow_records, 0);
    Ok(())
}

fn assert_late_png_structure(
    case: &mut Case,
    body_node: u64,
    body: &[u8],
) -> Result<(), Box<dyn Error>> {
    let mut expansion = ExpansionService::new(
        case,
        ExpansionLimits {
            depth: 1,
            objects: 8,
            input_bytes: body.len(),
            archive_entries: 1,
            member_bytes: body.len(),
            zip_work_bytes: body.len(),
            retained_bytes: body.len(),
        },
        None,
    );
    let outcome = expansion.expand_selected(body_node)?;
    assert!(outcome.complete);
    let structure = expansion
        .case()
        .nodes()
        .iter()
        .find(|node| {
            node.kind == "png_structure"
                && node
                    .details
                    .get("input_node")
                    .and_then(serde_json::Value::as_u64)
                    == Some(body_node)
        })
        .ok_or("late HTTP body was not expanded as a PNG structure")?;
    assert_eq!(
        structure.details.get("iend_end_offset"),
        Some(&serde_json::json!(body.len()))
    );
    assert_eq!(
        structure.details.get("bytes_after_iend"),
        Some(&serde_json::json!(0))
    );
    let structure_blob_id = structure
        .blob
        .as_deref()
        .ok_or("late PNG structure has no retained bytes")?;
    let structure_blob = expansion
        .case()
        .blobs()
        .iter()
        .find(|blob| blob.id == structure_blob_id)
        .ok_or("late PNG structure bytes are missing")?;
    assert_eq!(structure_blob.bytes, body);
    assert!(expansion.case().edges()?.iter().any(|edge| {
        edge.from == body_node
            && edge.to == structure.id
            && edge.relation == "parsed_as"
            && edge.status == EvidenceStatus::Observed
    }));
    Ok(())
}

#[test]
fn reports_flow_limit_omissions() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let capture_path = temporary.path().join("limited-flow.pcap");
    fs::write(&capture_path, capture_with_late_http(0, b"")?)?;
    let limits = Limits {
        frames: 1,
        ..Limits::default()
    };

    let coverage = acquire_full_source(&capture_path, limits, |_analysis| Ok(()))?;

    assert_eq!(coverage.source.packet_records, 2);
    assert_eq!(coverage.analysis.flows, 1);
    assert_eq!(coverage.analysis.incomplete_flows, 1);
    assert_eq!(coverage.analysis.selected_flow_records, 2);
    assert_eq!(coverage.analysis.retained_flow_records, 1);
    assert_eq!(coverage.analysis.omitted_flow_records, 1);
    assert!(coverage.cohort_analysis.is_none());
    Ok(())
}

#[test]
fn format_split_across_supplementary_pages_is_not_promoted() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let capture_path = temporary.path().join("split-page-object.pcap");
    let body = tiny_png()?;
    let split_at = body.len() / 2;
    let request_header = format!(
        "POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let mut first_payload = request_header.into_bytes();
    first_payload.extend_from_slice(
        body.get(..split_at)
            .ok_or("first PNG page fixture range is missing")?,
    );
    let second_payload = body
        .get(split_at..)
        .ok_or("second PNG page fixture range is missing")?;
    let second_sequence = 101_u32
        .checked_add(u32::try_from(first_payload.len())?)
        .ok_or("synthetic TCP sequence number overflow")?;
    let frames = [
        tcp_frame(100, 0x02, b"")?,
        tcp_frame(101, 0x18, &first_payload)?,
        tcp_frame(second_sequence, 0x18, second_payload)?,
    ];
    fs::write(&capture_path, capture_from_frames(&frames)?)?;
    let limits = Limits {
        frames: 1,
        units: 1,
        ..Limits::default()
    };
    let mut page_cases = Vec::new();

    let coverage = super::super::acquire_full_source_with_cohorts_in(
        &capture_path,
        temporary.path(),
        limits,
        |item| match item {
            super::super::FullSourceItem::Flow(_) | super::super::FullSourceItem::Cohort(_) => {
                Ok(())
            }
            super::super::FullSourceItem::FlowPage(page) => {
                let page_complete = page.result.complete;
                let mut case = page.result.case;
                let recovery = crate::workbench::recover_case(&mut case)?;
                assert_eq!(recovery.validated_artifact_count, 0);
                assert!(!page_complete);
                assert!(!case.collection_complete());
                assert!(case.limitations().iter().any(|message| {
                    message.contains(
                        "TCP/session/application state was not joined across page boundaries",
                    )
                }));
                page_cases.push(page.page_index);
                Ok(())
            }
        },
    )?;

    assert_eq!(page_cases, [1, 2]);
    assert_eq!(coverage.analysis.supplementary_pages.pages, 2);
    assert_eq!(coverage.analysis.supplementary_pages.flows, 1);
    assert_eq!(coverage.analysis.supplementary_pages.selected_records, 2);
    assert_eq!(coverage.analysis.supplementary_pages.retained_records, 2);
    assert_eq!(coverage.analysis.supplementary_pages.omitted_records, 0);
    Ok(())
}

#[test]
fn records_supplementary_page_reconstruction_omissions_separately() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let capture_path = temporary.path().join("supplementary-range-omission.pcap");
    let frames = [
        tcp_frame(100, 0x02, b"")?,
        tcp_frame(101, 0x10, b"")?,
        tcp_frame(101, 0x18, b"A")?,
        tcp_frame(102, 0x18, b"B")?,
        tcp_frame(103, 0x10, b"")?,
        tcp_frame(103, 0x10, b"")?,
    ];
    fs::write(&capture_path, capture_from_frames(&frames)?)?;
    let limits = Limits {
        frames: 2,
        units: 2,
        range_observations: 1,
        ..Limits::default()
    };
    let mut page_cases = 0_u64;

    let coverage = super::super::acquire_full_source_with_cohorts_in(
        &capture_path,
        temporary.path(),
        limits,
        |item| match item {
            super::super::FullSourceItem::Flow(_) | super::super::FullSourceItem::Cohort(_) => {
                Ok(())
            }
            super::super::FullSourceItem::FlowPage(page) => {
                page_cases += 1;
                let expected_omission = u64::from(page.page_index == 1);
                assert_page_capture_summary_omissions(&page.result.case, expected_omission)?;
                Ok(())
            }
        },
    )?;

    assert_eq!(page_cases, 2);
    assert_eq!(coverage.analysis.supplementary_pages.pages, 2);
    assert_eq!(coverage.analysis.omitted_tcp_records, 0);
    assert_eq!(coverage.analysis.omitted_fragments, 0);
    assert_eq!(coverage.analysis.omitted_sequence_ranges, 0);
    assert_eq!(coverage.analysis.omitted_tcp_bytes, 0);
    assert_eq!(coverage.analysis.omitted_tcp_observations, 0);
    let serialized = serde_json::to_value(&coverage)?;
    let page_reconstruction = serialized
        .pointer("/analysis/supplementary_pages/reconstruction_omissions")
        .ok_or("supplementary page reconstruction coverage is missing")?;
    for (field, expected) in [
        ("cases", 2),
        ("cases_with_omissions", 1),
        ("omitted_tcp_records", 0),
        ("omitted_fragments", 0),
        ("omitted_sequence_ranges", 1),
        ("omitted_tcp_bytes", 1),
        ("omitted_tcp_observations", 1),
        ("omitted_fragment_bytes", 0),
        ("omitted_fragment_observations", 0),
        ("unmeasured_omitted_ranges", 0),
        ("omitted_state_observations", 0),
    ] {
        assert_eq!(
            page_reconstruction.get(field),
            Some(&serde_json::json!(expected)),
            "unexpected supplementary page reconstruction counter: {field}"
        );
    }
    Ok(())
}

fn assert_page_capture_summary_omissions(
    case: &Case,
    expected_omission: u64,
) -> Result<(), Box<dyn Error>> {
    let summary = case
        .nodes()
        .iter()
        .find(|node| node.kind == "capture_summary")
        .ok_or("supplementary page capture summary is missing")?;
    for (field, expected) in [
        ("omitted_tcp_records", 0),
        ("omitted_fragments", 0),
        ("omitted_sequence_ranges", expected_omission),
        ("omitted_tcp_bytes", expected_omission),
        ("omitted_tcp_observations", expected_omission),
        ("omitted_fragment_bytes", 0),
        ("omitted_fragment_observations", 0),
        ("unmeasured_omitted_ranges", 0),
        ("omitted_state_observations", 0),
    ] {
        assert_eq!(
            summary.details.get(field),
            Some(&serde_json::json!(expected)),
            "unexpected page capture summary counter: {field}"
        );
    }
    Ok(())
}

#[test]
fn pair_cohort_groups_related_flows() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let capture_path = temporary.path().join("ip-pair.pcap");
    let mut capture = pcap_header();
    for (number, ports) in [(0_u32, (40_000, 80)), (1, (41_000, 21))] {
        append_record(
            &mut capture,
            number,
            &tcp_frame_on_ports(ports.0, ports.1, 100, 0x02, b"")?,
        )?;
    }
    fs::write(&capture_path, capture)?;

    let mut cohorts = Vec::new();
    let mut events = Vec::new();
    let coverage = super::super::acquire_full_source_with_cohorts_in(
        &capture_path,
        temporary.path(),
        Limits::default(),
        |item| match item {
            super::super::FullSourceItem::Flow(_) => {
                events.push("flow");
                Ok(())
            }
            super::super::FullSourceItem::FlowPage(_) => Ok(()),
            super::super::FullSourceItem::Cohort(analysis) => {
                events.push("cohort");
                cohorts.push(
                    analysis
                        .member_flows
                        .iter()
                        .map(|flow| flow.id)
                        .collect::<Vec<_>>(),
                );
                Ok(())
            }
        },
    )?;

    assert_eq!(cohorts.len(), 1);
    assert_eq!(events, ["flow", "flow", "cohort"]);
    assert_eq!(cohorts.first().ok_or("IP-pair cohort is missing")?.len(), 2);
    let cohort_coverage = coverage
        .cohort_analysis
        .ok_or("cohort analysis coverage was not recorded")?;
    assert_eq!(cohort_coverage.multi_flow_groups, 1);
    assert_eq!(cohort_coverage.complete_groups, 1);
    assert_eq!(cohort_coverage.reanalyzed_flows, 2);
    Ok(())
}

#[test]
fn pair_cohort_respects_vlan_scope() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let capture_path = temporary.path().join("ip-pair-scopes.pcap");
    let mut capture = pcap_header();
    for (number, vlan) in [(0_u32, 7_u16), (1, 8)] {
        let frame = tcp_frame_on_ports(40_000, 80, 100, 0x02, b"")?;
        append_record(&mut capture, number, &vlan_frame(&frame, vlan)?)?;
    }
    fs::write(&capture_path, capture)?;

    let mut cohorts = 0;
    let coverage = super::super::acquire_full_source_with_cohorts_in(
        &capture_path,
        temporary.path(),
        Limits::default(),
        |item| match item {
            super::super::FullSourceItem::Flow(_) | super::super::FullSourceItem::FlowPage(_) => {
                Ok(())
            }
            super::super::FullSourceItem::Cohort(_) => {
                cohorts += 1;
                Ok(())
            }
        },
    )?;

    assert_eq!(cohorts, 0);
    assert_eq!(coverage.analysis.flows, 2);
    assert_eq!(
        coverage
            .cohort_analysis
            .ok_or("cohort analysis coverage was not recorded")?
            .multi_flow_groups,
        0
    );
    Ok(())
}

#[test]
fn visits_flows_across_pages() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let capture_path = temporary.path().join("many-flows.pcap");
    let flow_count = FLOW_PAGE_SIZE + 1;
    fs::write(&capture_path, capture_with_flows(flow_count)?)?;
    let mut visited = 0;

    let coverage = acquire_full_source(&capture_path, Limits::default(), |_analysis| {
        visited += 1;
        Ok(())
    })?;

    assert_eq!(visited, flow_count);
    assert_eq!(coverage.source.packet_records, u64::try_from(flow_count)?);
    assert_eq!(coverage.analysis.flows, u64::try_from(flow_count)?);
    assert_eq!(
        coverage.analysis.selected_flow_records,
        u64::try_from(flow_count)?
    );
    Ok(())
}
