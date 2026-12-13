//! Canonical JSON conversion for source-reported capture collection conditions

use l2_pcap::CollectionSummary;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Error, Value};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SummaryJson {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authority: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    acquisition_quality: Option<String>,
    sections: u64,
    reported_sections: u64,
    incomplete_sections: u64,
    capture_dropped: u64,
    interface_dropped: u64,
    #[serde(default)]
    packet_block_packets_dropped: u64,
    #[serde(default)]
    packet_blocks_with_unavailable_drop_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enhanced_packet_packets_dropped: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    interface_statistics_interface_dropped: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    interface_statistics_os_dropped: Option<u64>,
}

impl From<CollectionSummary> for SummaryJson {
    fn from(summary: CollectionSummary) -> Self {
        Self {
            authority: Some(summary.authority().as_str().to_owned()),
            acquisition_quality: Some("unverified".to_owned()),
            sections: summary.sections,
            reported_sections: summary.reported_sections,
            incomplete_sections: summary.incomplete_sections,
            capture_dropped: summary.capture_dropped,
            interface_dropped: summary.interface_dropped,
            packet_block_packets_dropped: summary.packet_block_packets_dropped,
            packet_blocks_with_unavailable_drop_count: summary
                .packet_blocks_with_unavailable_drop_count,
            enhanced_packet_packets_dropped: summary.enhanced_packet_packets_dropped,
            interface_statistics_interface_dropped: summary.interface_statistics_interface_dropped,
            interface_statistics_os_dropped: summary.interface_statistics_os_dropped,
        }
    }
}

impl TryFrom<SummaryJson> for CollectionSummary {
    type Error = &'static str;

    fn try_from(value: SummaryJson) -> Result<Self, Self::Error> {
        if value.reported_sections > value.sections
            || value.incomplete_sections > value.reported_sections
        {
            return Err("collection summary counters are inconsistent");
        }
        let summary = Self {
            sections: value.sections,
            reported_sections: value.reported_sections,
            incomplete_sections: value.incomplete_sections,
            capture_dropped: value.capture_dropped,
            interface_dropped: value.interface_dropped,
            packet_block_packets_dropped: value.packet_block_packets_dropped,
            packet_blocks_with_unavailable_drop_count: value
                .packet_blocks_with_unavailable_drop_count,
            enhanced_packet_packets_dropped: value.enhanced_packet_packets_dropped,
            interface_statistics_interface_dropped: value.interface_statistics_interface_dropped,
            interface_statistics_os_dropped: value.interface_statistics_os_dropped,
        };
        // Old stored summaries lack these fields; new ones cannot assert trust
        if value
            .authority
            .as_deref()
            .is_some_and(|authority| authority != summary.authority().as_str())
            || value
                .acquisition_quality
                .as_deref()
                .is_some_and(|quality| quality != "unverified")
        {
            return Err("collection summary authority is inconsistent");
        }
        Ok(summary)
    }
}

/// Encode collection counters with the canonical public field names
///
/// # Errors
/// Returns a JSON serialization error
pub fn to_json(summary: CollectionSummary) -> Result<String, Error> {
    serde_json::to_string(&SummaryJson::from(summary))
}

/// Decode and validate the canonical collection summary representation
///
/// # Errors
/// Rejects malformed JSON, unknown fields, and inconsistent counters
pub fn from_json(value: &str) -> Result<CollectionSummary, Error> {
    let value: SummaryJson = serde_json::from_str(value)?;
    CollectionSummary::try_from(value).map_err(serde::de::Error::custom)
}

/// Deserialize and validate collection summary fields inside a report type
///
/// # Errors
/// Rejects malformed fields and inconsistent counters
pub fn deserialize<'de, D>(deserializer: D) -> Result<CollectionSummary, D::Error>
where
    D: Deserializer<'de>,
{
    let value = SummaryJson::deserialize(deserializer)?;
    CollectionSummary::try_from(value).map_err(serde::de::Error::custom)
}

/// Convert the same canonical representation for bounded evidence details
///
/// # Errors
/// Returns a JSON serialization error
pub fn to_value(summary: CollectionSummary) -> Result<Value, Error> {
    serde_json::to_value(SummaryJson::from(summary))
}

/// Return whether a source declaration reports incomplete collection
#[must_use]
pub const fn reports_incomplete_collection(summary: CollectionSummary) -> bool {
    summary.incomplete_sections > 0
        || summary.capture_dropped > 0
        || summary.interface_dropped > 0
        || summary.packet_block_packets_dropped > 0
        || summary.packet_blocks_with_unavailable_drop_count > 0
        || matches!(summary.enhanced_packet_packets_dropped, Some(1..))
        || matches!(summary.interface_statistics_interface_dropped, Some(1..))
        || matches!(summary.interface_statistics_os_dropped, Some(1..))
}

/// Serialize the summary for fields in report types
///
/// # Errors
/// Returns an error from the selected serializer
pub fn serialize<S>(summary: &CollectionSummary, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    SummaryJson::from(*summary).serialize(serializer)
}
