//! Attach source collection reports to workbench evidence cases

use crate::evidence::EvidenceError;
use l2_pcap::CollectionSummary;
use std::error::Error as StdError;

// Keep existing workbench callers on the shared report format
pub use l2_audit::capture_collection::{
    deserialize, from_json, reports_incomplete_collection, serialize, to_json, to_value,
};

/// Add source-reported collection quality to an analysis Case
///
/// Unknown reports add a limitation while leaving analysis coverage unchanged. A
/// reported incomplete section marks both the Case and its analysis result incomplete
/// A full detail budget retains the valid partial case with an explicit missing-summary limitation
///
/// # Errors
/// Returns other summary errors or an error when the Case cannot retain a limitation
pub fn apply_to_case(
    result: &mut crate::investigation::BuildResult,
    source_id: &str,
    summary: CollectionSummary,
) -> Result<(), Box<dyn StdError>> {
    let retained = result.case.add_node(
        "capture_collection_summary",
        None,
        Vec::new(),
        serde_json::json!({
            "source_id": source_id,
            "summary": to_value(summary)?,
        }),
    );
    match retained {
        Ok(_) => {}
        Err(error @ EvidenceError::TotalDetailsTooLarge { .. }) => {
            // Analysis may have filled the details budget before source quality is attached
            result.case.mark_incomplete(&format!(
                "Mandatory capture_collection_summary for source {source_id} was omitted after the evidence detail budget ({error}); source collection quality is unresolved"
            ))?;
            result.complete = false;
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    }
    result.case.add_limitation(&format!(
        "Source {source_id} acquisition quality is unverified (authority: {}); analysis is scoped to captured bytes",
        summary.authority().as_str()
    ))?;
    if summary.incomplete_sections > 0 {
        result.case.add_limitation(&format!(
            "Source {source_id} reports {} incomplete collection sections; analysis is scoped to the packets present",
            summary.incomplete_sections
        ))?;
    }
    if summary.packet_block_packets_dropped > 0 {
        result.case.add_limitation(&format!(
            "Source {source_id} reports {} packets dropped between packets in obsolete Packet Blocks; analysis is scoped to the packets present",
            summary.packet_block_packets_dropped
        ))?;
    }
    if summary.packet_blocks_with_unavailable_drop_count > 0 {
        result.case.add_limitation(&format!(
            "Source {source_id} has {} obsolete Packet Blocks with an unavailable drop count; analysis is scoped to the packets present",
            summary.packet_blocks_with_unavailable_drop_count
        ))?;
    }
    if let Some(drops @ 1..) = summary.enhanced_packet_packets_dropped {
        result.case.add_limitation(&format!(
            "Source {source_id} reports {drops} packets dropped between enhanced packets; analysis is scoped to the packets present"
        ))?;
    }
    if let Some(drops @ 1..) = summary.interface_statistics_interface_dropped {
        result.case.add_limitation(&format!(
            "Source {source_id} reports {drops} interface drops in cumulative statistics; analysis is scoped to the packets present"
        ))?;
    }
    if let Some(drops @ 1..) = summary.interface_statistics_os_dropped {
        result.case.add_limitation(&format!(
            "Source {source_id} reports {drops} operating-system drops in cumulative statistics; analysis is scoped to the packets present"
        ))?;
    }
    if reports_incomplete_collection(summary) {
        result.case.mark_incomplete(
            "A source-reported collection condition identifies incomplete acquisition",
        )?;
        result.complete = false;
    }
    Ok(())
}
