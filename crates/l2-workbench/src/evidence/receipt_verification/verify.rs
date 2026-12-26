//! Indexed-flow selection receipt verification and invariant checks

use super::{
    model::{
        FlowSelectionDetails, IndexFlowSelectionVerification, ReceiptVerificationError,
        ReceiptVerificationLimits, VERIFICATION_SCOPE,
    },
    parse::{ReceiptClaims, decode_claims},
};
use crate::{
    evidence::{Case, FLOW_SELECTION_KIND, FLOW_SELECTION_PREDICATE},
    reconstruction::{RecordRetentionLimit, RecordRetentionStatus},
};
use serde::Deserialize;

struct ReceiptInput<'a> {
    blob_id: &'a str,
    bytes: &'a [u8],
    details: &'a serde_json::Value,
}

/// Verify one version-1 indexed-flow receipt against its retained details and source reference
///
/// This checks internal case consistency, not whether an external index would replay identically
///
/// # Errors
/// Returns an explicit format, resource, allocation, or contradiction error
pub fn verify_index_flow_selection(
    case: &Case,
    node_id: u64,
    limits: ReceiptVerificationLimits,
) -> Result<IndexFlowSelectionVerification, ReceiptVerificationError> {
    let input = select_receipt(case, node_id, limits.max_receipt_bytes)?;
    let details = decode_details(input.details)?;
    let claims = decode_claims(input.bytes, limits.max_list_entries)?;
    verify_claims(case, &details, &claims)?;
    Ok(verification_report(
        case,
        node_id,
        input.blob_id,
        details,
        &claims,
    ))
}

fn select_receipt(
    case: &Case,
    node_id: u64,
    maximum_bytes: Option<usize>,
) -> Result<ReceiptInput<'_>, ReceiptVerificationError> {
    let node = case
        .node(node_id)
        .ok_or(ReceiptVerificationError::MissingNode { node: node_id })?;
    if node.kind != FLOW_SELECTION_KIND {
        return Err(ReceiptVerificationError::UnsupportedKind {
            kind: node.kind.clone(),
        });
    }
    if !node.ranges.is_empty() {
        return Err(ReceiptVerificationError::Contradiction {
            invariant: "node.ranges",
        });
    }

    let blob_id = node
        .blob
        .as_deref()
        .ok_or(ReceiptVerificationError::MissingReceiptBlob)?;
    let blob = case
        .blob(blob_id)
        .ok_or(ReceiptVerificationError::MissingReceiptBlob)?;
    if let Some(maximum) = maximum_bytes
        && blob.bytes.len() > maximum
    {
        return Err(ReceiptVerificationError::LimitExceeded {
            resource: "receipt bytes",
            maximum,
        });
    }
    Ok(ReceiptInput {
        blob_id,
        bytes: &blob.bytes,
        details: &node.details,
    })
}

fn decode_details(
    value: &serde_json::Value,
) -> Result<FlowSelectionDetails, ReceiptVerificationError> {
    let details = FlowSelectionDetails::deserialize(value)
        .map_err(|_| ReceiptVerificationError::DetailsJson)?;
    if details.representation != "json_blob" {
        return Err(ReceiptVerificationError::UnsupportedFormat { version: None });
    }
    if !matches!(details.receipt_schema_version, 1 | 2) {
        return Err(ReceiptVerificationError::UnsupportedFormat {
            version: Some(details.receipt_schema_version),
        });
    }
    Ok(details)
}

fn verify_claims(
    case: &Case,
    details: &FlowSelectionDetails,
    claims: &ReceiptClaims,
) -> Result<(), ReceiptVerificationError> {
    verify_detail(
        details.requested_flow_count == claims.requested_flow_count,
        "details.requested_flow_count",
    )?;
    verify_detail(
        details.flow_count == claims.flow_count,
        "details.flow_count",
    )?;
    verify_detail(
        details.duplicate_flow_selections_removed == claims.duplicate_flow_selections_removed,
        "details.duplicate_flow_selections_removed",
    )?;
    verify_detail(
        details.selected_records == claims.selected_records,
        "details.selected_records",
    )?;
    verify_detail(
        details.retained_input_records <= details.selected_records,
        "details.retained_input_records",
    )?;
    verify_detail(
        details
            .selected_records
            .checked_sub(details.retained_input_records)
            == Some(details.omitted_records),
        "details.omitted_records",
    )?;
    verify_retention_details(details)?;
    verify_detail(
        details.predicate == FLOW_SELECTION_PREDICATE,
        "details.predicate",
    )?;
    verify_detail(
        case.source(&details.source_id).is_some(),
        "details.source_id",
    )?;
    verify_detail(
        details.flow_id == claims.expected_flow_id,
        "details.flow_id",
    )
}

fn verify_retention_details(
    details: &FlowSelectionDetails,
) -> Result<(), ReceiptVerificationError> {
    match details.receipt_schema_version {
        1 => verify_detail(
            details.retention_status.is_none() && details.retention_limits.is_none(),
            "details.retention_status",
        ),
        2 => {
            let status = details
                .retention_status
                .ok_or(ReceiptVerificationError::DetailsJson)?;
            let limits = details
                .retention_limits
                .as_deref()
                .ok_or(ReceiptVerificationError::DetailsJson)?;
            let expected_status = if details.omitted_records == 0 {
                RecordRetentionStatus::Complete
            } else {
                RecordRetentionStatus::ResourceTruncatedPrefix
            };
            verify_detail(status == expected_status, "details.retention_status")?;
            verify_detail(
                (details.omitted_records == 0) == limits.is_empty(),
                "details.retention_limits",
            )?;
            let mut seen = 0_u8;
            for limit in limits {
                let mask = match limit {
                    RecordRetentionLimit::Frames => 0b001,
                    RecordRetentionLimit::Bytes => 0b010,
                    RecordRetentionLimit::Units => 0b100,
                };
                verify_detail(seen & mask == 0, "details.retention_limits")?;
                seen |= mask;
            }
            Ok(())
        }
        version => Err(ReceiptVerificationError::UnsupportedFormat {
            version: Some(version),
        }),
    }
}

fn verification_report(
    case: &Case,
    node_id: u64,
    blob_id: &str,
    details: FlowSelectionDetails,
    claims: &ReceiptClaims,
) -> IndexFlowSelectionVerification {
    IndexFlowSelectionVerification {
        schema_version: 1,
        verified: true,
        case_collection_complete: case.collection_complete(),
        node: node_id,
        kind: FLOW_SELECTION_KIND.to_owned(),
        receipt_blob: blob_id.to_owned(),
        receipt_schema_version: details.receipt_schema_version,
        verification_scope: VERIFICATION_SCOPE,
        source_id: details.source_id,
        requested_flow_count: claims.requested_flow_count,
        flow_count: claims.flow_count,
        duplicate_flow_selections_removed: claims.duplicate_flow_selections_removed,
        selected_records: details.selected_records,
        retained_input_records: details.retained_input_records,
        omitted_records: details.omitted_records,
    }
}

const fn verify_detail(
    condition: bool,
    invariant: &'static str,
) -> Result<(), ReceiptVerificationError> {
    if condition {
        Ok(())
    } else {
        Err(ReceiptVerificationError::Contradiction { invariant })
    }
}
