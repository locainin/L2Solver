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

#[test]
fn only_reported_loss_marks_collection_incomplete() {
    let clean = CollectionSummary {
        enhanced_packet_packets_dropped: Some(0),
        interface_statistics_interface_dropped: Some(0),
        interface_statistics_os_dropped: Some(0),
        ..CollectionSummary::default()
    };
    assert!(!capture_collection::reports_incomplete_collection(clean));
    assert!(!capture_collection::reports_incomplete_collection(
        CollectionSummary::default()
    ));
    for loss in [
        CollectionSummary {
            incomplete_sections: 1,
            ..clean
        },
        CollectionSummary {
            capture_dropped: 1,
            ..clean
        },
        CollectionSummary {
            interface_dropped: 1,
            ..clean
        },
        CollectionSummary {
            packet_block_packets_dropped: 1,
            ..clean
        },
        CollectionSummary {
            packet_blocks_with_unavailable_drop_count: 1,
            ..clean
        },
        CollectionSummary {
            enhanced_packet_packets_dropped: Some(1),
            ..clean
        },
        CollectionSummary {
            interface_statistics_interface_dropped: Some(1),
            ..clean
        },
        CollectionSummary {
            interface_statistics_os_dropped: Some(1),
            ..clean
        },
    ] {
        assert!(
            capture_collection::reports_incomplete_collection(loss),
            "{loss:?}"
        );
    }
}

#[test]
fn collection_fields_keep_distinct_counts() -> Result<(), Box<dyn std::error::Error>> {
    let expected = CollectionSummary {
        sections: 3,
        reported_sections: 2,
        incomplete_sections: 1,
        capture_dropped: 4,
        interface_dropped: 5,
        packet_block_packets_dropped: 6,
        packet_blocks_with_unavailable_drop_count: 7,
        enhanced_packet_packets_dropped: Some(8),
        interface_statistics_interface_dropped: Some(9),
        interface_statistics_os_dropped: Some(10),
    };
    let wire = json!({
        "authority": "source_declared", "acquisition_quality": "unverified",
        "sections": 3, "reported_sections": 2, "incomplete_sections": 1,
        "capture_dropped": 4, "interface_dropped": 5,
        "packet_block_packets_dropped": 6, "packet_blocks_with_unavailable_drop_count": 7,
        "enhanced_packet_packets_dropped": 8, "interface_statistics_interface_dropped": 9,
        "interface_statistics_os_dropped": 10
    });
    assert_eq!(capture_collection::from_json(&wire.to_string())?, expected);
    assert_eq!(capture_collection::to_value(expected)?, wire);
    let encoded = capture_collection::to_json(expected)?;
    assert_eq!(serde_json::from_str::<serde_json::Value>(&encoded)?, wire);
    Ok(())
}

#[test]
fn legacy_summary_rejects_inconsistent_declarations() -> Result<(), Box<dyn std::error::Error>> {
    let legacy = json!({
        "sections": 2, "reported_sections": 1, "incomplete_sections": 1,
        "capture_dropped": 0, "interface_dropped": 0
    });
    assert_eq!(
        capture_collection::from_json(&legacy.to_string())?,
        CollectionSummary {
            sections: 2,
            reported_sections: 1,
            incomplete_sections: 1,
            ..CollectionSummary::default()
        }
    );
    for (field, value) in [
        ("reported_sections", json!(3)),
        ("incomplete_sections", json!(2)),
        ("authority", json!("absent")),
        ("acquisition_quality", json!("verified")),
    ] {
        let mut invalid = legacy.clone();
        invalid
            .as_object_mut()
            .ok_or("expected summary object")?
            .insert(field.into(), value);
        assert!(
            capture_collection::from_json(&invalid.to_string()).is_err(),
            "{field}"
        );
    }
    Ok(())
}
