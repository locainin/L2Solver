use super::{
    TestResult, classic_with_link, cooked_fixture, dns, find_node, flow_id, temp_store, udp,
    verify_selection,
};
use l2_capture::InterfaceId;
use l2_workbench::{
    evidence::{Case, MAX_NODES, MAX_TOTAL_DETAILS_BYTES},
    reconstruction::Limits,
};
use std::io::Cursor;

fn assert_partial_scope(case: &Case, count: usize) -> TestResult {
    assert!(!case.collection_complete());
    assert!(
        case.nodes()
            .iter()
            .any(|n| n.kind == "capture_collection_summary")
    );
    let (_, verified) = verify_selection(case)?;
    assert!(verified.verified);
    assert_eq!(verified.retained_input_records, u64::try_from(count)?);
    case.validate()?;
    Ok(())
}

#[test]
fn saturated_selection_receipts() -> TestResult {
    let frame = cooked_fixture::cooked(
        udp(false, &dns(false))?.bytes(),
        113,
        InterfaceId {
            section: 0,
            index: 0,
        },
        0,
    )?;
    let (_tmp, mut store) = temp_store()?;
    let base = store.ingest(
        "baseline.pcap",
        Cursor::new(classic_with_link(113, 1, std::slice::from_ref(&frame))?),
    )?;
    let base_case = store.investigate_flow(flow_id(&store, &base.source_id, 1)?)?;
    let detail_bytes = serde_json::to_vec(&find_node(&base_case.case, "packet")?.details)?.len();
    let count = MAX_TOTAL_DETAILS_BYTES
        .checked_div(detail_bytes)
        .ok_or("empty packet details")?
        + 1;
    assert!(
        count + 16 < MAX_NODES,
        "fixture must reach details limit before node limit"
    );

    let bulk_bytes = classic_with_link(113, 1, &vec![frame.clone(); count])?;
    let source = store.ingest("bulk.pcap", Cursor::new(bulk_bytes))?;
    let flow = flow_id(&store, &source.source_id, 1)?;
    let limits = Limits {
        frames: u64::try_from(count)?,
        units: count,
        bytes: frame
            .captured_len()
            .checked_mul(count)
            .ok_or("capture size overflow")?,
        ..Limits::default()
    };

    let result = store.investigate_flows(&[flow], limits)?;
    assert!(!result.complete);
    assert_partial_scope(&result.case, count)?;
    assert!(
        result
            .case
            .limitations()
            .iter()
            .any(|t| t.contains("evidence resource budget"))
    );
    drop(result);

    // Page scope metadata must survive the same saturated analysis budget
    let mut pages = 0;
    let coverage = store.visit_flow_pages_after_prefix(flow, 0, limits, |page| {
        pages += 1;
        assert!(!page.result.complete);
        assert_partial_scope(&page.result.case, count)?;
        assert!(
            page.result
                .case
                .nodes()
                .iter()
                .any(|n| n.kind == "index_flow_page")
        );
        Ok(())
    })?;
    assert_eq!(
        (pages, coverage.retained_records),
        (1, u64::try_from(count)?)
    );
    Ok(())
}
