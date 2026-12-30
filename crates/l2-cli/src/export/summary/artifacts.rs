//! Render artifact inventory, `TShark` export status, and packet summaries

use super::super::{
    artifact_collection::{ArtifactCollection, ArtifactProvenance},
    coverage::tshark_is_complete,
};
use super::{Summary, completion_label, write_u64_lines};
use serde_json::Value;
use std::{
    collections::{BTreeSet, HashMap},
    error::Error,
    io::{self, Write},
};

pub(super) fn write_artifact_status(
    output: &mut impl Write,
    summary: &Summary<'_>,
) -> io::Result<()> {
    let artifacts = summary.discovery.artifacts;
    writeln!(
        output,
        "Artifact discovery within retained supported-transport flow Cases, bounded unordered source/scope/IP-pair cohorts, and known TShark object types: {}",
        summary.discovery.status
    )?;
    writeln!(
        output,
        "Artifact references selected: {}; retained: {}; omitted: {}; same-origin references suppressed: {}",
        artifacts.references_selected,
        artifacts.references_retained,
        artifacts.references_omitted,
        artifacts.same_origin_references_suppressed
    )?;
    write_u64_lines(
        output,
        &[
            (
                "Unique artifact files retained",
                artifacts.unique_artifacts_retained,
            ),
            (
                "Unique artifact bytes retained",
                artifacts.artifact_bytes_retained,
            ),
            (
                "Provenance bytes retained",
                artifacts.provenance_bytes_retained,
            ),
            ("Candidate bytes omitted", artifacts.candidate_bytes_omitted),
            (
                "Duplicate exact-byte references grouped",
                artifacts.duplicate_byte_references_grouped,
            ),
            (
                "Native complete HTTP bodies",
                artifacts.native_http_body_references_retained,
            ),
            (
                "FTP transfer candidates",
                artifacts.native_ftp_candidate_references_retained,
            ),
            (
                "Recovered artifact references retained",
                artifacts.recovered_artifact_references_retained,
            ),
            ("Exported artifacts", artifacts.unique_artifacts_retained),
        ],
    )?;
    for line in [
        "Coverage: native objects selected within retained supported-transport flow Cases and bounded unordered source/scope/IP-pair cohorts, plus available TShark object types",
        "FTP candidates are labeled as candidates because TCP connection boundaries do not prove file boundaries",
        "Cohorts group unordered source/scope/IP pairs; other cross-flow relationships are not tested",
        "TShark packet provenance is not reported",
        "Native origins use direct packet ranges and explicit evidence references; graph edges are not traversed",
    ] {
        writeln!(output, "{line}")?;
    }
    let limits = summary.discovery.limits;
    writeln!(
        output,
        "Artifact policy: at most {} files, {} artifact bytes, {} provenance entries, and {} provenance bytes",
        limits.artifacts, limits.artifact_bytes, limits.provenance_entries, limits.provenance_bytes
    )
}

pub(super) fn write_tshark_status(
    output: &mut impl Write,
    summary: &Summary<'_>,
) -> io::Result<()> {
    let policy = if summary.completion.tshark_required {
        "required"
    } else {
        "optional enrichment"
    };
    writeln!(output, "TShark completion policy: {policy}")?;
    writeln!(
        output,
        "TShark export: {}",
        completion_label(tshark_is_complete(summary.tshark, summary.tshark_error))
    )?;
    write_u64_lines(
        output,
        &[
            ("TShark objects exported", summary.tshark.objects_exported),
            (
                "TShark duplicate objects skipped",
                summary.tshark.duplicates,
            ),
            ("TShark objects skipped", summary.tshark.skipped),
            (
                "TShark unsafe entries skipped",
                summary.tshark.unsafe_entries_skipped,
            ),
        ],
    )?;
    if let Some(budget) = summary.tshark.export_budget {
        writeln!(
            output,
            "TShark temporary-object budget: {} logical bytes and {} files; private tmpfs bounds allocated data, cgroups bound child memory/tasks, and polling bounds observed logical bytes and file counts",
            budget.temporary_bytes, budget.temporary_files
        )?;
        writeln!(
            output,
            "TShark object-directory scan: {} entries inspected against the {}-file ceiling; the first over-budget entry is counted",
            summary.tshark.scan_entries, budget.temporary_files
        )?;
        if let Some(usage) = summary.tshark.export_usage {
            writeln!(
                output,
                "TShark temporary output observed: {} bytes and {} files; latest scan complete: {}",
                usage.temporary_bytes_peak,
                usage.temporary_files_peak,
                usage.temporary_scan_complete
            )?;
            writeln!(
                output,
                "TShark temporary tree entries observed: {} of {} allowed (file ceiling plus {} protocol directories)",
                usage.temporary_tree_entries_peak,
                budget
                    .temporary_files
                    .saturating_add(usage.protocol_directory_count),
                usage.protocol_directory_count
            )?;
        }
    } else {
        writeln!(output, "TShark temporary-object budget: not run")?;
    }
    for issue in summary
        .tshark_error
        .into_iter()
        .chain(summary.tshark.issues.iter().map(String::as_str))
    {
        writeln!(output, "TShark issue: {}", summary_text(issue))?;
    }
    Ok(())
}

pub(super) struct Inventory {
    pub(super) zip_groups: super::zip::Groups,
    artifact_files_by_node: HashMap<String, HashMap<u64, String>>,
}

pub(super) fn inventory(collection: &mut ArtifactCollection) -> Result<Inventory, Box<dyn Error>> {
    // A carved document may share the archive's input node. Only the validated
    // archive itself can supply the parent filename for its members
    let mut zip_groups = super::zip::Groups::default();
    let mut artifact_files_by_node = HashMap::<String, HashMap<u64, String>>::new();
    if collection.coverage().recovered_artifact_references_retained != 0 {
        collection.visit_artifact_origins(|file_name, _, provenance| {
            zip_groups.observe(file_name, provenance)?;
            if let (Some(case_id), Some(node)) = (&provenance.case_id, &provenance.node)
                && provenance
                    .selection
                    .as_ref()
                    .and_then(|selection| selection.get("validated_as"))
                    .and_then(Value::as_str)
                    == Some("zip_structure")
            {
                artifact_files_by_node
                    .entry(case_id.clone())
                    .or_default()
                    .entry(node.id)
                    .or_insert_with(|| file_name.to_owned());
            }
            Ok(())
        })?;
    }
    Ok(Inventory {
        zip_groups,
        artifact_files_by_node,
    })
}

pub(super) fn write_artifact_contents(
    output: &mut impl Write,
    collection: &mut ArtifactCollection,
    inventory: Inventory,
) -> Result<(), Box<dyn Error>> {
    if collection.coverage().native_http_body_references_retained == 0 {
        writeln!(output, "\nNo complete HTTP bodies were recovered")?;
    }
    let Inventory {
        zip_groups,
        artifact_files_by_node,
    } = inventory;
    zip_groups.write(output)?;
    let mut last_file = None::<String>;
    collection.visit_artifact_origins(|file_name, byte_length, provenance| {
        if provenance.category == "tshark_object" {
            return Ok(());
        }
        if last_file.as_deref() != Some(file_name) {
            writeln!(output, "  {file_name}  {byte_length} bytes")?;
            last_file = Some(file_name.to_owned());
        }
        let kind = provenance
            .description
            .as_deref()
            .or_else(|| provenance.node.as_ref().map(|node| node.kind.as_str()))
            .unwrap_or("recovered artifact");
        writeln!(output, "    Type: {}", summary_text(kind))?;
        if provenance.category == "recovered_artifact" {
            writeln!(output, "    Category: recovered artifact")?;
            write_archive_context(output, provenance, &artifact_files_by_node)?;
            let validation = provenance
                .selection
                .as_ref()
                .and_then(|selection| selection.get("validated_as"))
                .and_then(Value::as_str);
            if validation == Some("zip_structure") {
                let member_status = if provenance
                    .selection
                    .as_ref()
                    .and_then(|s| s.get("zip_integrity"))
                    .is_some()
                {
                    "see ZIP payload groups for member integrity"
                } else {
                    "member integrity unavailable"
                };
                writeln!(output, "    ZIP container recognized, {member_status}")?;
            } else if let Some(validation) = validation {
                writeln!(
                    output,
                    "    Structural validation: validated as {}",
                    summary_text(validation)
                )?;
            } else {
                writeln!(output, "    Structural validation: not recorded")?;
            }
        }
        if !provenance.signature_candidates.is_empty() {
            writeln!(
                output,
                "    Signature candidates retained: {}; details in manifest.json",
                provenance.signature_candidates.len()
            )?;
        }
        write_artifact_flow_tuples(output, provenance)?;
        let (packet_label, packets) = artifact_packet_summary(provenance);
        writeln!(output, "    {packet_label}: {packets}")?;
        Ok(())
    })?;
    Ok(())
}

fn write_archive_context(
    output: &mut impl Write,
    provenance: &ArtifactProvenance,
    artifact_files_by_node: &HashMap<String, HashMap<u64, String>>,
) -> io::Result<()> {
    let Some(selection) = provenance.selection.as_ref() else {
        return Ok(());
    };
    let Some(archive_path) = selection.get("archive_path").and_then(Value::as_str) else {
        return Ok(());
    };
    writeln!(
        output,
        "    Archive member path: {}",
        summary_text(archive_path)
    )?;
    let Some(parent) = selection.get("archive_parent").and_then(Value::as_object) else {
        return Ok(());
    };
    let Some(parent_id) = parent.get("node_id").and_then(Value::as_u64) else {
        return Ok(());
    };
    if let Some(case_id) = provenance.case_id.as_deref()
        && let Some(artifact_name) = artifact_files_by_node
            .get(case_id)
            .and_then(|nodes| nodes.get(&parent_id))
    {
        writeln!(
            output,
            "    Parent archive artifact: {} (node {parent_id})",
            summary_text(artifact_name.as_str())
        )?;
    } else if let Some(kind) = parent.get("kind").and_then(Value::as_str) {
        writeln!(
            output,
            "    Parent archive: {} node {parent_id}",
            summary_text(kind)
        )?;
    }
    // A nested archive has both a published filename and its own path in the outer archive
    if let Some(member_path) = parent.get("member_path").and_then(Value::as_str) {
        writeln!(
            output,
            "    Parent archive member: {} (node {parent_id})",
            summary_text(member_path)
        )?;
    }
    Ok(())
}

fn write_artifact_flow_tuples(
    output: &mut impl Write,
    provenance: &ArtifactProvenance,
) -> io::Result<()> {
    let flows = provenance
        .flow
        .as_ref()
        .map_or(provenance.supporting_flows.as_slice(), std::slice::from_ref);
    if flows.is_empty() {
        return Ok(());
    }
    writeln!(
        output,
        "    Capture-level indexed flow tuples; no MAC/device or application-session attribution:"
    )?;
    for flow in flows {
        let flow_label = flow.get("id").and_then(Value::as_i64).map_or_else(
            || "Flow index not recorded".to_owned(),
            |id| format!("Flow {id}"),
        );
        let protocol = match flow.get("protocol").and_then(Value::as_u64) {
            Some(6) => "TCP".to_owned(),
            Some(17) => "UDP".to_owned(),
            Some(protocol) => format!("IP protocol {protocol}"),
            None => "IP protocol not recorded".to_owned(),
        };
        let endpoint = |key| {
            flow.get(key)
                .and_then(Value::as_str)
                .unwrap_or("not recorded")
        };
        let port = |key| {
            flow.get(key)
                .and_then(Value::as_u64)
                .map_or_else(|| "not recorded".to_owned(), |value| value.to_string())
        };
        writeln!(
            output,
            "      {flow_label}: {protocol} {}:{} ↔ {}:{}",
            endpoint("endpoint_a"),
            port("port_a"),
            endpoint("endpoint_b"),
            port("port_b"),
        )?;
    }
    Ok(())
}

pub(in crate::export) fn write_tshark_contents(
    output: &mut impl Write,
    summary: &mut Summary<'_>,
) -> Result<(), Box<dyn Error>> {
    writeln!(
        output,
        "TShark email messages (IMF): {}",
        summary.tshark.imf_objects_exported
    )?;
    if summary
        .discovery
        .artifacts
        .tshark_object_references_retained
        != 0
    {
        writeln!(
            output,
            "\nTShark object observations (including exact-byte duplicates linked to existing artifacts):"
        )?;
        summary
            .artifacts
            .visit_artifact_origins(|file_name, byte_length, provenance| {
                if provenance.category != "tshark_object" {
                    return Ok(());
                }
                let protocol = provenance
                    .selection
                    .as_ref()
                    .and_then(|selection| selection.get("protocol"))
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                writeln!(
                    output,
                    "  {file_name}  {byte_length} bytes\n    Protocol: {protocol}"
                )?;
                Ok(())
            })?;
    }
    Ok(())
}

pub(in crate::export) fn summary_text(value: &str) -> String {
    const MAXIMUM_BYTES: usize = 512;

    let mut safe = String::new();
    for character in value.chars() {
        for encoded in character.escape_default() {
            if safe.len() + encoded.len_utf8() > MAXIMUM_BYTES {
                while safe.len() + '…'.len_utf8() > MAXIMUM_BYTES {
                    safe.pop();
                }
                safe.push('…');
                return safe;
            }
            safe.push(encoded);
        }
    }
    safe
}

pub(in crate::export) fn artifact_packet_summary(
    provenance: &ArtifactProvenance,
) -> (&'static str, String) {
    if let Some(ranges) = provenance
        .selection
        .as_ref()
        .and_then(|selection| selection.get("source_ranges"))
        .and_then(Value::as_array)
    {
        let packets = ranges
            .iter()
            .filter_map(|range| range.get("packet").and_then(Value::as_u64))
            .collect();
        return (
            "Packets for exact selected bytes",
            format_packet_ranges(packets),
        );
    }

    let packets = provenance
        .node
        .as_ref()
        .map(|node| node.ranges.as_slice())
        .filter(|ranges| !ranges.is_empty())
        .unwrap_or(provenance.source_ranges.as_slice())
        .iter()
        .filter_map(|range| range.packet)
        .collect();
    ("Packets", format_packet_ranges(packets))
}

fn format_packet_ranges(packets: BTreeSet<u64>) -> String {
    let mut iterator = packets.into_iter();
    let Some(mut start) = iterator.next() else {
        return String::from("not recorded");
    };
    let mut end = start;
    let mut ranges = Vec::new();
    let format_range = |s: u64, e: u64| {
        if s == e {
            s.to_string()
        } else {
            format!("{s}-{e}")
        }
    };
    for packet in iterator {
        if end.checked_add(1) != Some(packet) {
            ranges.push(format_range(start, end));
            start = packet;
        }
        end = packet;
    }
    ranges.push(format_range(start, end));
    ranges.join(", ")
}
