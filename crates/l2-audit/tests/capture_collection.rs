use l2_audit::capture_collection;
use l2_pcap::CollectionSummary;
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Deserialize, Serialize)]
struct Report {
    #[serde(with = "capture_collection")]
    collection: CollectionSummary,
}

#[test]
fn report_distinguishes_unknown_and_zero_drops() -> Result<(), Box<dyn std::error::Error>> {
    let report = Report {
        collection: CollectionSummary {
            enhanced_packet_packets_dropped: Some(0),
            packet_blocks_with_unavailable_drop_count: 1,
            ..CollectionSummary::default()
        },
    };
    let value = serde_json::to_value(report)?;
    let summary = value.get("collection").ok_or("missing collection")?;
    assert_eq!(
        summary.get("enhanced_packet_packets_dropped"),
        Some(&json!(0))
    );
    assert!(summary.get("interface_statistics_os_dropped").is_none());
    assert_eq!(
        summary.get("acquisition_quality"),
        Some(&json!("unverified"))
    );
    let decoded: Report = serde_json::from_value(value)?;
    assert!(capture_collection::reports_incomplete_collection(
        decoded.collection
    ));
    Ok(())
}
