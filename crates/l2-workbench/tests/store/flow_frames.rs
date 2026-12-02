use super::{capture, frames};
use l2_workbench::{
    evidence::{ReceiptVerificationLimits, verify_index_flow_selection},
    reconstruction::Limits,
    sha256,
    store::{FlowPageError, Options, Store},
};
use std::{error::Error, fs, io::Cursor};

#[test]
fn frame_bytes() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let frames = [
        frames::tcp(false, 100, 2, b"")?,
        frames::tcp(false, 101, 0x10, b"first")?,
        frames::tcp_ports(false, (41_000, 8_000), 700, 0x10, b"other flow")?,
        frames::tcp(false, 106, 0x10, b"second")?,
    ];
    let mut store = Store::create(temporary.path(), Options::default())?;
    let source = store.ingest("capture.pcap", Cursor::new(capture(&frames)?))?;
    let flow = store
        .packet(&source.source_id, 1)?
        .flow
        .ok_or("missing TCP flow")?;
    let mut observed = Vec::new();

    store.visit_flow_frames(flow, |packet, frame| {
        observed.push((packet.number, frame.bytes().to_vec()));
        Ok(())
    })?;

    assert_eq!(observed.len(), 3);
    for (index, expected_packet) in [1_u32, 2, 4].into_iter().enumerate() {
        let (packet_number, bytes) = observed.get(index).ok_or("flow packet is missing")?;
        assert_eq!(*packet_number, expected_packet);
        assert_eq!(
            bytes,
            frames
                .get(usize::try_from(expected_packet - 1)?)
                .ok_or("fixture packet is missing")?
                .bytes()
        );
    }
    Ok(())
}

#[test]
fn retained_bytes() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let capture_bytes = capture(&[frames::tcp(false, 100, 2, b"hello")?])?;
    let mut store = Store::create(temporary.path(), Options::default())?;
    let source = store.ingest("capture.pcap", Cursor::new(&capture_bytes))?;
    let flow = store
        .packet(&source.source_id, 1)?
        .flow
        .ok_or("missing TCP flow")?;
    let digest = sha256(&capture_bytes);
    fs::write(
        temporary
            .path()
            .join("sources")
            .join(format!("{digest}.pcap")),
        vec![0; capture_bytes.len()],
    )?;

    let error = store
        .visit_flow_frames(flow, |_, _| Ok(()))
        .err()
        .ok_or_else(|| std::io::Error::other("changed packet data must not reach the visitor"))?;

    assert!(error.to_string().contains("retained packet bytes changed"));
    Ok(())
}

#[test]
fn page_order() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let frames = [
        frames::tcp(false, 100, 0x18, b"same")?,
        frames::tcp_ports(false, (41_000, 8_000), 700, 0x18, b"peer")?,
        frames::tcp(false, 104, 0x18, b"same")?,
        frames::tcp(false, 108, 0x18, b"same")?,
        frames::tcp_ports(false, (41_000, 8_000), 704, 0x18, b"peer")?,
        frames::tcp(false, 112, 0x18, b"same")?,
        frames::tcp(false, 116, 0x18, b"same")?,
    ];
    let mut store = Store::create(temporary.path(), Options::default())?;
    let source = store.ingest("paged-flow.pcap", Cursor::new(capture(&frames)?))?;
    let flow = store
        .packet(&source.source_id, 1)?
        .flow
        .ok_or("missing TCP flow")?;
    let page_bytes = frames
        .first()
        .ok_or("first fixture frame is missing")?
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
    let mut observed_pages = Vec::new();

    let coverage = store.visit_flow_pages_after_prefix(flow, 1, limits, |page| {
        assert_flow_page(&store, &source.source_id, &page)?;
        observed_pages.push(page.page_index);
        Ok(())
    })?;

    assert_eq!(observed_pages, [1, 2]);
    assert_eq!(coverage.pages, 2);
    assert_eq!(coverage.selected_records, 4);
    assert_eq!(coverage.retained_records, 4);
    assert_eq!(coverage.omitted_records, 0);
    let mut pages = Vec::new();
    let coverage = store.visit_flow_pages_after_prefix(flow, 0, limits, |page| {
        pages.push((page.first_packet, page.last_packet, page.selected_records));
        Ok(())
    })?;
    assert_eq!(pages, [(1, 3, 2), (4, 6, 2), (7, 7, 1)]);
    assert_eq!(
        (coverage.selected_records, coverage.retained_records),
        (5, 5)
    );

    let coverage = store.visit_flow_pages_after_prefix(flow, 5, limits, |_| {
        Err("a complete prefix must not produce a page".into())
    })?;
    assert_eq!((coverage.pages, coverage.selected_records), (0, 0));
    let error = store
        .visit_flow_pages_after_prefix(flow, 6, limits, |_| Ok(()))
        .err()
        .ok_or("a prefix beyond the indexed count must fail")?;
    assert!(error.to_string().contains("prefix exceeds"));
    Ok(())
}

fn assert_flow_page(
    store: &Store,
    source_id: &str,
    page: &l2_workbench::store::FlowPageAnalysis,
) -> Result<(), Box<dyn Error>> {
    let packet_records = page
        .result
        .case
        .nodes()
        .iter()
        .filter(|node| node.kind == "packet")
        .collect::<Vec<_>>();
    let packet_numbers = packet_records
        .iter()
        .map(|node| {
            node.details
                .get("record")
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| "packet record number is missing".into())
        })
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    let (expected_numbers, expected_hash) = match page.page_index {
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
    assert_eq!(packet_numbers, expected_numbers);
    assert_eq!(page.first_packet, u32::try_from(expected_numbers[0])?);
    assert_eq!(page.last_packet, u32::try_from(expected_numbers[1])?);
    assert_eq!(page.selected_records, 2);
    assert_eq!(page.retained_records, 2);
    assert_eq!(page.omitted_records, 0);
    assert!(!page.result.complete);
    assert!(!page.result.case.collection_complete());
    assert!(page.result.case.limitations().iter().any(|message| {
        message.contains("TCP/session/application state was not joined across page boundaries")
    }));
    // Pin the complete Case bytes as well as the independently verified receipt
    assert_eq!(sha256(&page.result.case.to_json()?), expected_hash);
    let selection = page
        .result
        .case
        .nodes()
        .iter()
        .find(|node| node.kind == "index_flow_selection")
        .ok_or("flow page selection is missing")?;
    let receipt = verify_index_flow_selection(
        &page.result.case,
        selection.id,
        ReceiptVerificationLimits::default(),
    )?;
    assert!(receipt.verified);
    assert_eq!(
        (
            receipt.selected_records,
            receipt.retained_input_records,
            receipt.omitted_records
        ),
        (2, 2, 0)
    );
    assert_page_packet_ranges(store, source_id, &packet_records)?;
    Ok(())
}

fn assert_page_packet_ranges(
    store: &Store,
    source_id: &str,
    packet_records: &[&l2_workbench::evidence::Node],
) -> Result<(), Box<dyn Error>> {
    for node in packet_records {
        let number = node
            .details
            .get("record")
            .and_then(serde_json::Value::as_u64)
            .ok_or("packet record number is missing")?;
        let expected_range = store.packet(source_id, u32::try_from(number)?)?;
        assert_eq!(node.ranges, [expected_range.range]);
    }
    Ok(())
}

#[test]
fn oversized_page() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let frames = [frames::tcp(false, 100, 0x18, b"too large")?];
    let mut store = Store::create(temporary.path(), Options::default())?;
    let source = store.ingest("oversized-flow-page.pcap", Cursor::new(capture(&frames)?))?;
    let flow = store
        .packet(&source.source_id, 1)?
        .flow
        .ok_or("missing TCP flow")?;
    let limits = Limits {
        bytes: frames
            .first()
            .ok_or("fixture frame is missing")?
            .bytes()
            .len()
            .checked_sub(1)
            .ok_or("fixture frame is empty")?,
        ..Limits::default()
    };

    let error = store
        .visit_flow_pages_after_prefix(flow, 0, limits, |_| Ok(()))
        .err()
        .ok_or("an oversized page record must return a typed error")?;

    assert!(error.downcast_ref::<FlowPageError>().is_some());
    assert!(error.to_string().contains("cannot fit one flow page"));
    Ok(())
}
