use super::{TestResult, bytes_node};
use l2_workbench::{
    evidence::{
        Case, EvidenceError, IndexFlowSelectionVerification, ReceiptVerificationError,
        ReceiptVerificationLimits, verify_index_flow_selection,
    },
    sha256,
};
use serde_json::{Value, json};

const SOURCE_BYTES: &[u8] = b"indexed source";
const PREDICATE: &str = "source_interface_vlan_bidirectional_unfragmented_transport_tuple";
const VALID_RECEIPT: &[u8] = br#"{"requested_flow_ids":[9,3,9],"flow_contributions":[{"flow_id":9,"packet_records":2},{"flow_id":3,"packet_records":1}]}"#;

fn valid_details() -> Value {
    json!({
        "representation": "json_blob",
        "receipt_schema_version": 1,
        "flow_count": 2,
        "requested_flow_count": 3,
        "duplicate_flow_selections_removed": 1,
        "selected_records": 3,
        "retained_input_records": 3,
        "omitted_records": 0,
        "source_id": format!("sha256:{}", sha256(SOURCE_BYTES)),
        "predicate": PREDICATE,
    })
}

fn details_with(extra: &[(&str, Value)]) -> TestResult<Value> {
    let mut details = valid_details();
    let obj = details
        .as_object_mut()
        .ok_or("receipt details are not an object")?;
    for (k, v) in extra {
        obj.insert((*k).to_owned(), v.clone());
    }
    Ok(details)
}

fn case_with_receipt(receipt: &[u8], details: Value) -> TestResult<Case> {
    let mut case = Case::new();
    case.add_source(
        "capture.pcap",
        "capture",
        u64::try_from(SOURCE_BYTES.len())?,
        &sha256(SOURCE_BYTES),
        None,
    )?;
    bytes_node(&mut case, "index_flow_selection", receipt, details)?;
    // The semantic verifier must operate on a normal validated case, including after persistence
    Ok(Case::from_json(&case.to_json()?)?)
}

fn verify(case: &Case) -> Result<IndexFlowSelectionVerification, ReceiptVerificationError> {
    verify_index_flow_selection(case, 1, ReceiptVerificationLimits::default())
}

#[test]
fn valid_flow_and_v2_retention_receipts_verify_consistency() -> TestResult {
    let report = verify(&case_with_receipt(VALID_RECEIPT, valid_details())?)?;
    assert!(report.verified);
    assert_eq!(
        (
            report.node,
            report.requested_flow_count,
            report.flow_count,
            report.duplicate_flow_selections_removed,
            report.selected_records,
            report.retained_input_records,
            report.omitted_records,
            report.verification_scope,
        ),
        (
            1,
            3,
            2,
            1,
            3,
            3,
            0,
            "receipt_internal_consistency_and_source_reference"
        )
    );

    let complete = case_with_receipt(
        VALID_RECEIPT,
        details_with(&[
            ("receipt_schema_version", json!(2)),
            ("retention_status", json!("complete")),
            ("retention_limits", json!([])),
        ])?,
    )?;
    let report = verify(&complete)?;
    assert_eq!(
        (report.receipt_schema_version, report.omitted_records),
        (2, 0)
    );

    let truncated = case_with_receipt(
        VALID_RECEIPT,
        details_with(&[
            ("receipt_schema_version", json!(2)),
            ("retained_input_records", json!(1)),
            ("omitted_records", json!(2)),
            ("retention_status", json!("resource_truncated_prefix")),
            ("retention_limits", json!(["frames", "units"])),
        ])?,
    )?;
    let report = verify(&truncated)?;
    assert_eq!(
        (
            report.receipt_schema_version,
            report.selected_records,
            report.retained_input_records,
            report.omitted_records,
        ),
        (2, 3, 1, 2)
    );
    Ok(())
}

#[test]
fn receipt_parser_and_loader_reject_malformed_duplicate_and_unknown_fields() -> TestResult {
    for receipt in [
        b"{".as_slice(),
        br#"{"requested_flow_ids":[9,3,9],"requested_flow_ids":[9,3,9],"flow_contributions":[{"flow_id":9,"packet_records":2},{"flow_id":3,"packet_records":1}]}"#,
        br#"{"requested_flow_ids":[9,3,9],"flow_contributions":[{"flow_id":9,"flow_id":9,"packet_records":2},{"flow_id":3,"packet_records":1}]}"#,
        br#"{"requested_flow_ids":[9,3,9],"flow_contributions":[{"flow_id":9,"packet_records":2},{"flow_id":3,"packet_records":1}],"future":true}"#,
        br#"{"requested_flow_ids":[9,3,9],"flow_contributions":[{"flow_id":9,"packet_records":2,"future":true},{"flow_id":3,"packet_records":1}]}"#,
    ] {
        assert!(matches!(
            verify(&case_with_receipt(receipt, valid_details())?),
            Err(ReceiptVerificationError::ReceiptJson)
        ));
    }

    let encoded = String::from_utf8(case_with_receipt(VALID_RECEIPT, valid_details())?.to_json()?)?;
    for replacement in [
        "\"selected_records\":3,\"selected_records\":4",
        "\"selected_records\":3,\"future_field\":true",
    ] {
        let mutated = encoded.replace("\"selected_records\":3", replacement);
        assert!(matches!(
            Case::from_json(mutated.as_bytes()),
            Err(EvidenceError::InvalidJson)
        ));
    }
    Ok(())
}

type ContradictionCase<'a> = (&'a [u8], Vec<(&'a str, Value)>, &'a str);

#[test]
fn verifier_rejects_contradictions_unsupported_versions_and_entry_limits() -> TestResult {
    let reordered = br#"{"requested_flow_ids":[9,3,9],"flow_contributions":[{"flow_id":3,"packet_records":1},{"flow_id":9,"packet_records":2}]}"#;
    let repeated_single =
        br#"{"requested_flow_ids":[7,7],"flow_contributions":[{"flow_id":7,"packet_records":1}]}"#;
    let cases: &[ContradictionCase<'_>] = &[
        (
            VALID_RECEIPT,
            vec![
                ("receipt_schema_version", json!(2)),
                ("retained_input_records", json!(1)),
                ("omitted_records", json!(2)),
                ("retention_status", json!("complete")),
                ("retention_limits", json!([])),
            ],
            "details.retention_status",
        ),
        (
            VALID_RECEIPT,
            vec![
                ("receipt_schema_version", json!(2)),
                ("retained_input_records", json!(1)),
                ("omitted_records", json!(2)),
                ("retention_status", json!("resource_truncated_prefix")),
                ("retention_limits", json!([])),
            ],
            "details.retention_limits",
        ),
        (reordered, Vec::new(), "flow_contributions.first_seen_order"),
        (
            VALID_RECEIPT,
            vec![("selected_records", json!(4))],
            "details.selected_records",
        ),
        (
            VALID_RECEIPT,
            vec![("source_id", json!(format!("sha256:{}", "0".repeat(64))))],
            "details.source_id",
        ),
        (
            repeated_single,
            vec![
                ("flow_count", json!(1)),
                ("requested_flow_count", json!(2)),
                ("duplicate_flow_selections_removed", json!(1)),
                ("selected_records", json!(1)),
                ("retained_input_records", json!(1)),
                ("flow_id", json!(7)),
            ],
            "details.flow_id",
        ),
    ];
    for (receipt, overrides, expected) in cases {
        let case = case_with_receipt(receipt, details_with(overrides)?)?;
        assert!(matches!(
            verify(&case),
            Err(ReceiptVerificationError::Contradiction { invariant }) if invariant == *expected
        ));
    }

    let unsupported = case_with_receipt(
        VALID_RECEIPT,
        details_with(&[("receipt_schema_version", json!(3))])?,
    )?;
    assert!(matches!(
        verify(&unsupported),
        Err(ReceiptVerificationError::UnsupportedFormat { version: Some(3) })
    ));
    Ok(())
}

#[test]
fn verifier_enforces_receipt_byte_and_entry_limits() -> TestResult {
    let valid = case_with_receipt(VALID_RECEIPT, valid_details())?;
    verify_index_flow_selection(
        &valid,
        1,
        ReceiptVerificationLimits {
            max_receipt_bytes: Some(VALID_RECEIPT.len()),
            max_list_entries: Some(5),
        },
    )?;
    for (max_bytes, max_entries, expected) in [
        (Some(VALID_RECEIPT.len() - 1), None, "receipt bytes"),
        (None, Some(4), "receipt list entries"),
    ] {
        let limits = ReceiptVerificationLimits {
            max_receipt_bytes: max_bytes,
            max_list_entries: max_entries,
        };
        assert!(matches!(
            verify_index_flow_selection(&valid, 1, limits),
            Err(ReceiptVerificationError::LimitExceeded { resource, .. }) if resource == expected
        ));
    }
    Ok(())
}
