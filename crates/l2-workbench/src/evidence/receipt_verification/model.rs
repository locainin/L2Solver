//! Receipt verification limits, errors, reports, and strict node details schema

use crate::reconstruction::{RecordRetentionLimit, RecordRetentionStatus};
use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::value::RawValue;
use std::fmt;

pub(super) const VERIFICATION_SCOPE: &str = "receipt_internal_consistency_and_source_reference";

/// Optional analyst-selected budgets for one receipt verification
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReceiptVerificationLimits {
    /// Maximum encoded receipt bytes, with no additional ceiling when absent
    pub max_receipt_bytes: Option<usize>,
    /// Maximum combined entries across all receipt lists
    pub max_list_entries: Option<usize>,
}

/// A structural or semantic failure in a built-in receipt
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReceiptVerificationError {
    /// The selected node does not exist in the validated case
    MissingNode { node: u64 },
    /// The selected node is not a supported built-in receipt
    UnsupportedKind { kind: String },
    /// The receipt node has no retained byte blob
    MissingReceiptBlob,
    /// The retained receipt is not strict JSON matching its versioned schema
    ReceiptJson,
    /// The retained node details do not match the strict built-in schema
    DetailsJson,
    /// The representation or schema version is not supported
    UnsupportedFormat { version: Option<u64> },
    /// An optional caller-selected verification budget was exceeded
    LimitExceeded {
        resource: &'static str,
        maximum: usize,
    },
    /// Temporary verification state could not be allocated
    AllocationFailed { resource: &'static str },
    /// Two retained claims contradict one another
    Contradiction { invariant: &'static str },
}

impl fmt::Display for ReceiptVerificationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingNode { node } => write!(formatter, "evidence node {node} does not exist"),
            Self::UnsupportedKind { kind } => {
                write!(
                    formatter,
                    "node kind {kind:?} has no built-in receipt verifier"
                )
            }
            Self::MissingReceiptBlob => {
                formatter.write_str("built-in receipt node has no retained blob")
            }
            Self::ReceiptJson => formatter.write_str("invalid built-in receipt JSON"),
            Self::DetailsJson => formatter.write_str("invalid built-in receipt details"),
            Self::UnsupportedFormat { version } => match version {
                Some(version) => write!(
                    formatter,
                    "unsupported built-in receipt schema version {version}"
                ),
                None => formatter.write_str("unsupported built-in receipt representation"),
            },
            Self::LimitExceeded { resource, maximum } => {
                write!(
                    formatter,
                    "{resource} exceed the selected maximum {maximum}"
                )
            }
            Self::AllocationFailed { resource } => {
                write!(formatter, "could not allocate {resource}")
            }
            Self::Contradiction { invariant } => {
                write!(formatter, "built-in receipt contradicts {invariant}")
            }
        }
    }
}

impl std::error::Error for ReceiptVerificationError {}

/// Verified scalar claims from one version-1 indexed-flow selection receipt
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IndexFlowSelectionVerification {
    pub schema_version: u32,
    pub verified: bool,
    pub case_collection_complete: bool,
    pub node: u64,
    pub kind: String,
    pub receipt_blob: String,
    pub receipt_schema_version: u64,
    pub verification_scope: &'static str,
    pub source_id: String,
    pub requested_flow_count: u64,
    pub flow_count: u64,
    pub duplicate_flow_selections_removed: u64,
    pub selected_records: u64,
    pub retained_input_records: u64,
    pub omitted_records: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FlowSelectionDetails {
    pub(super) representation: String,
    pub(super) receipt_schema_version: u64,
    pub(super) flow_count: u64,
    pub(super) requested_flow_count: u64,
    pub(super) duplicate_flow_selections_removed: u64,
    pub(super) selected_records: u64,
    pub(super) retained_input_records: u64,
    pub(super) omitted_records: u64,
    #[serde(default, deserialize_with = "deserialize_optional_non_null")]
    pub(super) retention_status: Option<RecordRetentionStatus>,
    #[serde(default, deserialize_with = "deserialize_optional_non_null")]
    pub(super) retention_limits: Option<Vec<RecordRetentionLimit>>,
    pub(super) source_id: String,
    pub(super) predicate: String,
    #[serde(default, deserialize_with = "deserialize_optional_non_null")]
    pub(super) flow_id: Option<i64>,
}

pub(in crate::evidence) fn raw_flow_selection_details_are_valid(raw: &RawValue) -> bool {
    serde_json::from_str::<FlowSelectionDetails>(raw.get()).is_ok()
}

fn deserialize_optional_non_null<'de, T, D>(deserializer: D) -> Result<Option<T>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    // Missing means absent, while an explicit null is not a valid generated claim
    Option::<T>::deserialize(deserializer)?
        .map(Some)
        .ok_or_else(|| de::Error::custom("optional receipt field must not be null"))
}
