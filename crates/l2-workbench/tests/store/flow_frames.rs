use super::{
    TestResult, capture, flow_id, frames, ingest_frames, packet_records, source_pcap_path,
    temp_store, verify_selection,
};
use l2_workbench::{
    reconstruction::Limits,
    sha256,
    store::{FlowPageAnalysis, FlowPageError, Store},
};
use std::{fs, io::Cursor};

#[test]
fn frame_bytes_and_tampered_retained_rejection() -> TestResult {
    let (_tmp, mut store) = temp_store()?;
    let pkts = [
        frames::tcp(false, 100, 2, b"")?,
        frames::tcp(false, 101, 0x10, b"first")?,
        frames::tcp_ports(false, (41_000, 8_000), 700, 0x10, b"other flow")?,
        frames::tcp(false, 106, 0x10, b"second")?,
    ];
    let source = ingest_frames(&mut store, "capture.pcap", &pkts)?;
    let flow = flow_id(&store, &source.source_id, 1)?;
    let mut observed = Vec::new();
    store.visit_flow_frames(flow, |p, f| {
        observed.push((p.number, f.bytes().to_vec()));
        Ok(())
    })?;
    assert_eq!(observed.len(), 3);
    for (idx, expected_num) in [1_u32, 2, 4].into_iter().enumerate() {
        let (num, bytes) = observed.get(idx).ok_or("flow packet missing")?;
        let fixture = pkts
            .get(usize::try_from(expected_num - 1)?)
            .ok_or("fixture missing")?;
        assert_eq!((*num, bytes.as_slice()), (expected_num, fixture.bytes()));
    }

    // Tampered retained bytes never reach the visitor
    let (tmp2, mut s2) = temp_store()?;
    let raw = capture(&[frames::tcp(false, 100, 2, b"hello")?])?;
    let src2 = s2.ingest("capture.pcap", Cursor::new(&raw))?;
    let f2 = flow_id(&s2, &src2.source_id, 1)?;
    fs::write(
        source_pcap_path(tmp2.path(), &src2.source_id)?,
        vec![0; raw.len()],
    )?;
    let err = s2
        .visit_flow_frames(f2, |_, _| Ok(()))
        .err()
        .ok_or("changed data must fail")?;
    assert!(err.to_string().contains("retained packet bytes changed"));
    Ok(())
}

fn assert_flow_page(store: &Store, source_id: &str, page: &FlowPageAnalysis) -> TestResult {
    let (expected_nums, expected_hash) = match page.page_index {
        1 => (
            [3_u64, 4],
            "eb088d6cac772c9adf18e4780060301de4fda233fed79f9b3e1c87e94428bc48",
        ),
        2 => (
            [6_u64, 7],
            "005b0b5dae63f4750c1ab068ca3c1fd4581d32d50894f7b9fd8e6cbad7c005e4",
        ),
        _ => return Err("unexpected supplementary page index".into()),
    };
    let case = &page.result.case;
    assert_eq!(packet_records(case), expected_nums);
    assert_eq!(
        (page.first_packet, page.last_packet),
        (
            u32::try_from(expected_nums[0])?,
            u32::try_from(expected_nums[1])?
        )
    );
    assert_eq!(
        (
            page.selected_records,
            page.retained_records,
            page.omitted_records
        ),
        (2, 2, 0)
    );
    assert!(!page.result.complete && !case.collection_complete());
    assert!(case.limitations().iter().any(|m| {
        m.contains("TCP/session/application state was not joined across page boundaries")
    }));
    assert_eq!(sha256(&case.to_json()?), expected_hash);
    let (_, receipt) = verify_selection(case)?;
    assert!(receipt.verified);
    assert_eq!(
        (
            receipt.selected_records,
            receipt.retained_input_records,
            receipt.omitted_records
        ),
        (2, 2, 0)
    );
    for node in case.nodes().iter().filter(|n| n.kind == "packet") {
        let num = node
            .details
            .get("record")
            .and_then(serde_json::Value::as_u64)
            .ok_or("packet record number missing")?;
        assert_eq!(
            node.ranges,
            [store.packet(source_id, u32::try_from(num)?)?.range]
        );
    }
    Ok(())
}

#[test]
fn page_order_and_oversized_page() -> TestResult {
    let (_tmp, mut store) = temp_store()?;
    let pkts = [
        frames::tcp(false, 100, 0x18, b"same")?,
        frames::tcp_ports(false, (41_000, 8_000), 700, 0x18, b"peer")?,
        frames::tcp(false, 104, 0x18, b"same")?,
        frames::tcp(false, 108, 0x18, b"same")?,
        frames::tcp_ports(false, (41_000, 8_000), 704, 0x18, b"peer")?,
        frames::tcp(false, 112, 0x18, b"same")?,
        frames::tcp(false, 116, 0x18, b"same")?,
    ];
    let source = ingest_frames(&mut store, "paged-flow.pcap", &pkts)?;
    let flow = flow_id(&store, &source.source_id, 1)?;
    let page_bytes = pkts
        .first()
        .ok_or("first fixture frame missing")?
        .bytes()
        .len()
        .checked_mul(2)
        .ok_or("page byte limit overflow")?;
    let limits = Limits {
        frames: 2,
        bytes: page_bytes,
        units: 2,
        ..Limits::default()
    };

    let mut observed = Vec::new();
    let cov = store.visit_flow_pages_after_prefix(flow, 1, limits, |page| {
        assert_flow_page(&store, &source.source_id, &page)?;
        observed.push(page.page_index);
        Ok(())
    })?;
    assert_eq!(observed, [1, 2]);
    assert_eq!(
        (
            cov.pages,
            cov.selected_records,
            cov.retained_records,
            cov.omitted_records
        ),
        (2, 4, 4, 0)
    );

    let mut pages = Vec::new();
    let cov0 = store.visit_flow_pages_after_prefix(flow, 0, limits, |p| {
        pages.push((p.first_packet, p.last_packet, p.selected_records));
        Ok(())
    })?;
    assert_eq!(pages, [(1, 3, 2), (4, 6, 2), (7, 7, 1)]);
    assert_eq!((cov0.selected_records, cov0.retained_records), (5, 5));

    let cov5 =
        store.visit_flow_pages_after_prefix(flow, 5, limits, |_| Err("complete prefix".into()))?;
    assert_eq!((cov5.pages, cov5.selected_records), (0, 0));
    let err = store
        .visit_flow_pages_after_prefix(flow, 6, limits, |_| Ok(()))
        .err()
        .ok_or("prefix beyond count must fail")?;
    assert!(err.to_string().contains("prefix exceeds"));

    // Oversized single record returns FlowPageError
    let (_t2, mut s2) = temp_store()?;
    let big = [frames::tcp(false, 100, 0x18, b"too large")?];
    let src2 = ingest_frames(&mut s2, "oversized-flow-page.pcap", &big)?;
    let f2 = flow_id(&s2, &src2.source_id, 1)?;
    let tight = Limits {
        bytes: big
            .first()
            .ok_or("missing frame")?
            .bytes()
            .len()
            .checked_sub(1)
            .ok_or("empty frame")?,
        ..Limits::default()
    };
    let err = s2
        .visit_flow_pages_after_prefix(f2, 0, tight, |_| Ok(()))
        .err()
        .ok_or("oversized must fail")?;
    assert!(err.downcast_ref::<FlowPageError>().is_some());
    assert!(err.to_string().contains("cannot fit one flow page"));
    Ok(())
}
