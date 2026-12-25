use super::{TestResult, find_node, flow_id, frames, open_db, pcapng_single, temp_store};
use l2_capture::{
    CaptureMetadata, CaptureTimestamp, CapturedFrame, LinkType, TimestampResolution,
    TimestampSource,
};
use l2_pcap::{CollectionGoal, CollectionReport, CollectionStopReason, CollectionSummary};
use l2_workbench::{
    capture_collection,
    investigation::BuildResult,
    store::{Options, Source, Store},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{error::Error, io::Cursor};

#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
struct SummaryField {
    #[serde(
        default,
        serialize_with = "l2_workbench::capture_collection::serialize",
        deserialize_with = "l2_workbench::capture_collection::deserialize"
    )]
    collection_summary: CollectionSummary,
}

fn frame() -> Result<CapturedFrame, Box<dyn Error>> {
    let base = frames::tcp(false, 1, 0x18, b"collection")?;
    let meta = base.metadata();
    let ts = CaptureTimestamp::new(
        1,
        TimestampResolution::MICROSECOND,
        0,
        TimestampSource::CaptureFile,
    );
    let meta = CaptureMetadata::new(
        meta.interface(),
        meta.original_len(),
        None,
        Some(ts),
        meta.direction(),
        meta.vlan(),
        meta.fcs(),
    )
    .with_link_type(meta.link_type());
    Ok(CapturedFrame::new(base.bytes().to_vec(), meta)?)
}

fn pcapng_with_packet_block_drops(
    frame: &CapturedFrame,
    drops: u16,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = pcapng_single(frame, None)?;
    let (mut cursor, mut found) = (0_usize, false);
    while cursor < bytes.len() {
        let header = bytes
            .get(cursor..cursor.checked_add(8).ok_or("block header overflow")?)
            .ok_or("truncated generated block header")?;
        let block_type =
            u32::from_le_bytes(header.get(..4).ok_or("missing block type")?.try_into()?);
        let block_len = usize::try_from(u32::from_le_bytes(
            header.get(4..8).ok_or("missing block length")?.try_into()?,
        ))?;
        let block_end = cursor
            .checked_add(block_len)
            .ok_or("block length overflow")?;
        if block_len < 12 || block_end > bytes.len() {
            return Err("invalid generated block length".into());
        }
        if block_type == 6 {
            bytes
                .get_mut(cursor..cursor + 4)
                .ok_or("missing type field")?
                .copy_from_slice(&2_u32.to_le_bytes());
            bytes
                .get_mut(cursor + 10..cursor + 12)
                .ok_or("missing drops field")?
                .copy_from_slice(&drops.to_le_bytes());
            found = true;
        }
        cursor = block_end;
    }
    if !found {
        return Err("generated capture contains no enhanced packet block".into());
    }
    Ok(bytes)
}

fn assert_selected_case_quality(
    analysis: &BuildResult,
    source_id: &str,
    summary: CollectionSummary,
) -> TestResult {
    assert!(!analysis.complete && !analysis.case.collection_complete());
    let quality = find_node(&analysis.case, "capture_collection_summary")?;
    assert_eq!(quality.details.get("source_id"), Some(&json!(source_id)));
    assert_eq!(
        quality.details.get("summary"),
        Some(&capture_collection::to_value(summary)?)
    );
    assert!(
        analysis
            .case
            .limitations()
            .iter()
            .any(|l| l.contains("source-reported collection") && l.contains("incomplete"))
    );
    Ok(())
}

#[test]
fn incomplete_and_unreported_sources_reopen_and_verify() -> TestResult {
    let (tmp, mut store) = temp_store()?;
    let report = CollectionReport::new(
        CollectionStopReason::Unavailable,
        CollectionGoal::Packets,
        1,
        2,
        3,
        true,
    );
    let receipt = store.ingest(
        "reported.pcapng",
        Cursor::new(pcapng_single(&frame()?, Some(report))?),
    )?;
    let expected = CollectionSummary {
        sections: 1,
        reported_sections: 1,
        incomplete_sections: 1,
        capture_dropped: 2,
        interface_dropped: 3,
        ..CollectionSummary::default()
    };
    let expected_json = capture_collection::to_value(expected)?;
    assert_eq!(receipt.collection_summary, expected);
    assert_eq!(
        serde_json::to_value(&receipt)?.get("collection_summary"),
        Some(&expected_json)
    );

    let mut sources = Vec::<Source>::new();
    store.visit_sources(|s| {
        sources.push(s);
        Ok(())
    })?;
    let src = sources.first().ok_or("source missing")?;
    assert_eq!(src.collection_summary, expected);
    assert_eq!(
        serde_json::to_value(src)?.get("collection_summary"),
        Some(&expected_json)
    );

    let inv = store.inventory()?;
    assert_eq!(
        (
            inv.collection_summary,
            inv.sources_with_unknown_collection_quality
        ),
        (expected, 1)
    );
    assert_eq!(
        serde_json::to_value(inv)?.get("collection_summary"),
        Some(&expected_json)
    );

    let analysis = store.investigate_flow(flow_id(&store, &receipt.source_id, 1)?)?;
    assert_selected_case_quality(&analysis, &receipt.source_id, expected)?;
    drop(store);
    Store::open(tmp.path(), Options::default())?.verify_sources()?;
    Ok(())
}

#[test]
fn unreported_source_marks_quality_unverified() -> TestResult {
    // Missing collection report is not counted as clean
    let (_t2, mut s2) = temp_store()?;
    let unrep = s2.ingest(
        "unreported.pcapng",
        Cursor::new(pcapng_single(&frame()?, None)?),
    )?;
    assert_eq!(
        unrep.collection_summary,
        CollectionSummary {
            sections: 1,
            ..CollectionSummary::default()
        }
    );
    let inv2 = s2.inventory()?;
    assert_eq!(
        (
            inv2.collection_summary.incomplete_sections,
            inv2.sources_with_unknown_collection_quality
        ),
        (0, 1)
    );
    let a2 = s2.investigate_flow(flow_id(&s2, &unrep.source_id, 1)?)?;
    assert!(a2.complete);
    assert!(
        a2.case
            .limitations()
            .iter()
            .any(|l| l.contains("acquisition quality is unverified"))
    );
    Ok(())
}

#[test]
fn collection_summary_json_roundtrip_and_tamper_detection() -> TestResult {
    let summary = CollectionSummary {
        sections: 2,
        reported_sections: 1,
        incomplete_sections: 1,
        capture_dropped: 8,
        interface_dropped: 9,
        ..CollectionSummary::default()
    };
    assert_eq!(
        capture_collection::from_json(&capture_collection::to_json(summary)?)?,
        summary
    );
    let field = SummaryField {
        collection_summary: summary,
    };
    assert_eq!(
        serde_json::from_str::<SummaryField>(&serde_json::to_string(&field)?)?,
        field
    );
    assert_eq!(
        serde_json::from_str::<SummaryField>("{}")?.collection_summary,
        CollectionSummary::default()
    );
    assert_eq!(
        capture_collection::from_json(
            r#"{"sections":1,"reported_sections":1,"incomplete_sections":0,"capture_dropped":0,"interface_dropped":0}"#
        )?,
        CollectionSummary {
            sections: 1,
            reported_sections: 1,
            ..CollectionSummary::default()
        }
    );
    assert!(capture_collection::from_json(
        r#"{"sections":1,"reported_sections":2,"incomplete_sections":0,"capture_dropped":0,"interface_dropped":0}"#
    ).is_err());

    // Deep verification detects tampered persisted summary
    let (tmp, mut store) = temp_store()?;
    let report = CollectionReport::new(
        CollectionStopReason::PacketLimit,
        CollectionGoal::Packets,
        1,
        0,
        0,
        true,
    );
    let receipt = store.ingest(
        "reported.pcapng",
        Cursor::new(pcapng_single(&frame()?, Some(report))?),
    )?;
    drop(store);
    open_db(tmp.path())?.execute(
        "UPDATE sources SET collection_summary=?1 WHERE sha256=?2",
        [
            r#"{"sections":1,"reported_sections":1,"incomplete_sections":0,"capture_dropped":0,"interface_dropped":9}"#,
            receipt.source_id.as_str(),
        ],
    )?;
    assert!(
        Store::open(tmp.path(), Options::default())?
            .verify_sources()
            .is_err()
    );
    Ok(())
}

#[test]
fn packet_block_drops_and_interface_loss_persistence() -> TestResult {
    let (tmp, mut store) = temp_store()?;
    let base = frame()?;
    let receipt = store.ingest(
        "packet-block-drops.pcapng",
        Cursor::new(pcapng_with_packet_block_drops(&base, 11)?),
    )?;
    store.ingest(
        "packet-block-unavailable.pcapng",
        Cursor::new(pcapng_with_packet_block_drops(&base, u16::MAX)?),
    )?;
    assert_eq!(
        (
            receipt.collection_summary.sections,
            receipt.collection_summary.packet_block_packets_dropped
        ),
        (1, 11)
    );
    drop(store);

    let store = Store::open(tmp.path(), Options::default())?;
    assert_eq!(
        store.inventory()?.collection_summary,
        CollectionSummary {
            sections: 2,
            packet_block_packets_dropped: 11,
            packet_blocks_with_unavailable_drop_count: 1,
            ..CollectionSummary::default()
        }
    );
    let retained = store.frame(&receipt.source_id, 1)?;
    assert_eq!(
        retained.metadata().original_len(),
        base.metadata().original_len()
    );
    assert_eq!(retained.metadata().link_type(), LinkType::Ethernet);
    assert!(matches!(
        retained.metadata().locator(),
        Some(l2_capture::CaptureLocator::PcapNg { block_type: 2, .. })
    ));
    store.verify_sources()?;

    // Interface statistics block drops accumulate across sources
    let (t2, mut s2) = temp_store()?;
    for drops in [5_u64, 7] {
        let mut bytes = pcapng_single(&base, None)?;
        let mut stats = vec![0; 12];
        stats.extend_from_slice(&5_u16.to_le_bytes());
        stats.extend_from_slice(&8_u16.to_le_bytes());
        stats.extend_from_slice(&drops.to_le_bytes());
        stats.extend_from_slice(&0_u32.to_le_bytes());
        let len = u32::try_from(stats.len() + 12)?;
        bytes.extend_from_slice(&5_u32.to_le_bytes());
        bytes.extend_from_slice(&len.to_le_bytes());
        bytes.extend_from_slice(&stats);
        bytes.extend_from_slice(&len.to_le_bytes());
        let r = s2.ingest(&format!("loss-{drops}.pcapng"), Cursor::new(bytes))?;
        assert_eq!(
            r.collection_summary.interface_statistics_interface_dropped,
            Some(drops)
        );
    }
    drop(s2);
    let s2 = Store::open(t2.path(), Options::default())?;
    let summary = s2.inventory()?.collection_summary;
    assert_eq!(
        (
            summary.interface_statistics_interface_dropped,
            summary.interface_statistics_os_dropped
        ),
        (Some(12), None)
    );
    s2.verify_sources()?;
    Ok(())
}
