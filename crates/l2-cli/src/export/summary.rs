//! Render artifact descriptions and extraction coverage for terminal readers

mod artifacts;
mod zip;

#[cfg(test)]
pub(super) use artifacts::artifact_packet_summary;
pub(super) use artifacts::{summary_text, write_tshark_contents};

#[cfg(test)]
use super::artifact_collection::ArtifactProvenance;
use super::{
    artifact_collection::ArtifactCollection,
    coverage::{
        DiscoveryCoverage, ExportCompletion, PerCaseBudgetRange, RecoveryCoverage,
        RecoveryResourceCoverage, cohort_analysis_complete, flow_analysis_complete,
        flow_reconstruction_coverage,
    },
    evidence,
    evidence::EvidenceCoverage,
    limitations::{LimitationSpool, limitations_required},
    tshark_objects,
};
use crate::workbench;
use artifacts::{write_artifact_contents, write_artifact_status, write_tshark_status};
use std::{
    error::Error,
    fs::File,
    io::{self, BufWriter, Write},
    path::Path,
};

pub(super) struct Summary<'a> {
    pub(super) capture: &'a Path,
    pub(super) memory_limit: u64,
    pub(super) completion: &'a ExportCompletion,
    pub(super) coverage: &'a workbench::full_source::FullSourceCoverage,
    pub(super) discovery: DiscoveryCoverage,
    pub(super) artifacts: &'a mut ArtifactCollection,
    pub(super) evidence: EvidenceCoverage,
    pub(super) tshark: &'a tshark_objects::Collection,
    pub(super) tshark_error: Option<&'a str>,
    pub(super) limitations: &'a mut LimitationSpool,
}

const fn completion_label(complete: bool) -> &'static str {
    if complete { "complete" } else { "partial" }
}

fn write_u64_lines(output: &mut impl Write, lines: &[(&str, u64)]) -> io::Result<()> {
    for (label, value) in lines {
        writeln!(output, "{label}: {value}")?;
    }
    Ok(())
}

pub(super) fn write_summary(
    directory: &Path,
    summary: &mut Summary<'_>,
) -> Result<(), Box<dyn Error>> {
    let mut output = BufWriter::new(File::create_new(directory.join("summary.txt"))?);
    writeln!(output, "L2Solver capture export")?;
    write_export_completion(&mut output, summary.completion)?;
    // Display integrity warnings before the detailed budgets and artifact inventory
    let inventory = artifacts::inventory(summary.artifacts)?;
    inventory.zip_groups.write_warning(&mut output)?;
    writeln!(
        output,
        "Recovery memory budget: {} bytes ({} MiB)",
        summary.memory_limit,
        summary.memory_limit >> 20
    )?;
    write_source_identity(&mut output, summary)?;
    write_flow_status(&mut output, summary)?;
    write_cohort_status(&mut output, summary)?;
    write_recovery_status(&mut output, &summary.discovery.recovery)?;
    write_evidence_status(&mut output, summary.evidence)?;
    write_artifact_status(&mut output, summary)?;
    write_tshark_status(&mut output, summary)?;
    write_artifact_contents(&mut output, summary.artifacts, inventory)?;
    write_tshark_contents(&mut output, summary)?;
    if limitations_required(summary) {
        writeln!(output, "Additional limitations: see limitations.txt")?;
    }
    output
        .into_inner()
        .map_err(io::IntoInnerError::into_error)?
        .sync_all()?;
    Ok(())
}

fn write_evidence_status(output: &mut impl Write, evidence: EvidenceCoverage) -> io::Result<()> {
    let storage = if evidence.budget_bytes == evidence::STREAM_ALL_CASES {
        "streaming all Cases".to_owned()
    } else {
        format!("{} byte aggregate storage budget", evidence.budget_bytes)
    };
    writeln!(
        output,
        "Evidence sidecar: {}; {} Cases retained ({} compressed bytes; {} logical JSONL bytes), {} omitted ({} compressed bytes; {} logical JSONL bytes), {storage}",
        evidence::SIDECAR_FILE_NAME,
        evidence.retained_cases,
        evidence.retained_bytes,
        evidence.raw_retained_bytes,
        evidence.omitted_cases,
        evidence.omitted_bytes,
        evidence.raw_omitted_bytes,
    )
}

fn write_export_completion(
    output: &mut impl Write,
    completion: &ExportCompletion,
) -> io::Result<()> {
    let status = completion_label(completion.complete);
    let exit_status = if completion.complete { 0 } else { 3 };
    writeln!(
        output,
        "Overall export: {status} (exit status {exit_status})"
    )?;
    if !completion.incomplete_components.is_empty() {
        writeln!(output, "Incomplete components:")?;
        for item in &completion.incomplete_components {
            writeln!(
                output,
                "- {}: {}",
                item.component,
                summary_text(&item.reason)
            )?;
        }
    }
    Ok(())
}

fn write_source_identity(output: &mut impl Write, summary: &Summary<'_>) -> io::Result<()> {
    let source = &summary.coverage.source;
    writeln!(
        output,
        "Capture: {}",
        summary_text(&summary.capture.to_string_lossy())
    )?;
    writeln!(output, "Full-source ingest: complete to EOF")?;
    write_u64_lines(
        output,
        &[
            ("Source bytes read", source.bytes),
            ("Source packet records", source.packet_records),
            (
                "Supported transport records",
                source.supported_transport_records,
            ),
            (
                "Packets without supported transport",
                source.packets_without_supported_transport,
            ),
        ],
    )?;
    if source.packet_records != 0 && source.supported_transport_records == 0 {
        writeln!(
            output,
            "Native transport analysis: not performed; no source records had a supported transport envelope"
        )?;
    }
    Ok(())
}

fn write_flow_status(output: &mut impl Write, summary: &Summary<'_>) -> io::Result<()> {
    let label = completion_label(flow_analysis_complete(summary.coverage));
    let analysis = &summary.coverage.analysis;
    writeln!(output, "Per-flow analysis: {label}")?;
    writeln!(output, "Per-flow native analysis: {label}")?;
    writeln!(
        output,
        "Flow Cases visited: {} ({} complete, {} incomplete)",
        analysis.flows, analysis.complete_flows, analysis.incomplete_flows
    )?;
    writeln!(
        output,
        "Flow records selected: {}; retained: {}; omitted: {}",
        analysis.selected_flow_records,
        analysis.retained_flow_records,
        analysis.omitted_flow_records
    )?;
    let pages = analysis.supplementary_pages;
    writeln!(
        output,
        "Supplementary flow pages: {} across {} flows; selected records: {}; retained records: {}; omitted records: {}",
        pages.pages,
        pages.flows,
        pages.selected_records,
        pages.retained_records,
        pages.omitted_records
    )?;
    if pages.pages != 0 {
        write_reconstruction_omissions(
            output,
            "Supplementary page",
            pages.reconstruction_omissions,
            true,
        )?;
    }
    writeln!(
        output,
        "Flow retention limits: {} prefix-truncated; {} frame-limited; {} byte-limited; {} unit-limited",
        analysis.selection_truncated_flows,
        analysis.frame_limited_flows,
        analysis.byte_limited_flows,
        analysis.unit_limited_flows
    )?;
    writeln!(
        output,
        "Sequence range omissions affect {} flows",
        analysis.range_omission_flows
    )?;
    write_reconstruction_omissions(
        output,
        "Flow",
        flow_reconstruction_coverage(summary.coverage),
        true,
    )
}

fn write_cohort_status(output: &mut impl Write, summary: &Summary<'_>) -> io::Result<()> {
    writeln!(
        output,
        "Unordered source/scope/IP-pair cohorts: {}",
        completion_label(cohort_analysis_complete(summary.coverage))
    )?;
    if let Some(cohorts) = summary.coverage.cohort_analysis {
        writeln!(
            output,
            "Cohort groups: {} multi-flow ({} complete, {} incomplete), {} split; chunks: {} ({} complete, {} incomplete)",
            cohorts.multi_flow_groups,
            cohorts.complete_groups,
            cohorts.incomplete_groups,
            cohorts.split_groups,
            cohorts.analysis_chunks,
            cohorts.complete_chunks,
            cohorts.incomplete_chunks
        )?;
        writeln!(
            output,
            "Cohort records selected: {}; retained: {}; omitted: {}; flows reanalyzed: {}; singleton chunks skipped: {}; oversized flows skipped: {}",
            cohorts.selected_records,
            cohorts.retained_records,
            cohorts.omitted_records,
            cohorts.reanalyzed_flows,
            cohorts.singleton_chunks_skipped,
            cohorts.oversized_flows_skipped
        )?;
    }
    write_reconstruction_omissions(
        output,
        "Cohort",
        summary.coverage.cohort_reconstruction,
        true,
    )
}

pub(super) fn write_reconstruction_omissions(
    output: &mut impl Write,
    scope: &str,
    coverage: workbench::full_source::ReconstructionOmissionCoverage,
    include_zero: bool,
) -> io::Result<()> {
    if include_zero || coverage.cases_with_omissions != 0 {
        let case_label = if coverage.cases == 1 { "Case" } else { "Cases" };
        writeln!(
            output,
            "{scope} reconstruction omissions: {} TCP records, {} fragments, {} ranges, {} TCP byte positions affected by omitted observations, span limits, or rejected ranges, {} TCP observations, {} fragment byte positions affected by omitted observations, span limits, or rejected ranges, {} fragment observations, {} state observations, {} unmeasured ranges (in {} of {} {case_label})",
            coverage.omitted_tcp_records,
            coverage.omitted_fragments,
            coverage.omitted_sequence_ranges,
            coverage.omitted_tcp_bytes,
            coverage.omitted_tcp_observations,
            coverage.omitted_fragment_bytes,
            coverage.omitted_fragment_observations,
            coverage.omitted_state_observations,
            coverage.unmeasured_omitted_ranges,
            coverage.cases_with_omissions,
            coverage.cases
        )?;
    }
    Ok(())
}

pub(super) fn write_recovery_status(
    output: &mut impl Write,
    recovery: &RecoveryCoverage,
) -> io::Result<()> {
    write_recovery_coverage(output, recovery)?;
    write_u64_lines(
        output,
        &[
            ("Recovery candidates evaluated", recovery.candidates),
            (
                "Complete negative transform searches",
                recovery.complete_negative_transform_searches,
            ),
            (
                "Structurally validated recovery artifacts",
                recovery.validated_artifacts,
            ),
        ],
    )?;
    writeln!(
        output,
        "Recovery omission entries: {} (one entry may cover multiple omitted inputs or report details)",
        recovery.omissions
    )?;
    writeln!(output, "Recovery cycle skips: {}", recovery.cycle_skips)?;
    write_recovery_resource_status(output, &recovery.resources)
}

pub(super) fn write_recovery_coverage(
    output: &mut impl Write,
    recovery: &RecoveryCoverage,
) -> io::Result<()> {
    writeln!(
        output,
        "Paged file checks: {} unexamined frame occurrences, {} inconclusive transform searches",
        recovery.unexamined_frame_occurrences, recovery.inconclusive_frame_transforms
    )?;
    let status_rows = [
        (
            "Default recovery Case evidence collection",
            recovery.flow_cases_with_incomplete_case_evidence_collection,
            recovery.cohort_cases_with_incomplete_case_evidence_collection,
            ("complete", "incomplete"),
            None,
        ),
        (
            "Default recovery discovery input coverage",
            recovery.flow_cases_with_incomplete_discovery_input_coverage,
            recovery.cohort_cases_with_incomplete_discovery_input_coverage,
            ("complete", "incomplete"),
            Some(format!(
                "; {} framing input runs and {} record input frames omitted; {} eligible record frame hypotheses excluded from bounded learning samples and retained for schema application",
                recovery.omitted_framing_input_runs,
                recovery.omitted_record_input_frames,
                recovery.record_learning_frames_not_sampled,
            )),
        ),
        (
            "Default recovery search exhaustiveness within the declared plan",
            recovery.flow_cases_with_non_exhaustive_search,
            recovery.cohort_cases_with_non_exhaustive_search,
            ("exhaustive", "non-exhaustive"),
            None,
        ),
        (
            "Default recovery rule application",
            recovery.flow_cases_with_incomplete_application,
            recovery.cohort_cases_with_incomplete_application,
            ("complete", "incomplete"),
            None,
        ),
        (
            "Default recovery report details",
            recovery.flow_cases_with_incomplete_report_details,
            recovery.cohort_cases_with_incomplete_report_details,
            ("complete", "incomplete"),
            None,
        ),
    ];
    for (title, flow_incomplete, cohort_incomplete, labels, suffix) in status_rows {
        let flow_status =
            recovery_case_status(recovery.flow_cases, flow_incomplete, "flow", labels)?;
        let cohort_status =
            recovery_case_status(recovery.cohort_cases, cohort_incomplete, "cohort", labels)?;
        writeln!(
            output,
            "{title}: {flow_status}; {cohort_status}{}",
            suffix.as_deref().unwrap_or("")
        )?;
    }
    Ok(())
}

fn recovery_case_status(
    total: u64,
    incomplete: u64,
    case_kind: &str,
    (complete_label, incomplete_label): (&str, &str),
) -> io::Result<String> {
    let complete = total.checked_sub(incomplete).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "recovery status count exceeds the number of Cases",
        )
    })?;
    Ok(if total == 0 {
        format!("not applicable (no {case_kind} Cases)")
    } else {
        format!("{complete} {complete_label}, {incomplete} {incomplete_label} {case_kind} Cases")
    })
}

fn write_recovery_resource_status(
    output: &mut impl Write,
    resources: &RecoveryResourceCoverage,
) -> io::Result<()> {
    writeln!(
        output,
        "Recovery resource Cases: {}",
        resources.recovery_cases
    )?;
    let budgets = [
        (
            "input-byte ceiling per input item",
            resources.input_bytes_per_item_by_case,
        ),
        (
            "output-byte ceiling per candidate result",
            resources.output_bytes_per_candidate_by_case,
        ),
        ("work-byte ceiling per Case", resources.work_bytes_per_case),
        (
            "retained-index work ceiling per Case",
            resources.case_index_work_units_per_case,
        ),
        (
            "candidate task-identity byte ceiling per Case",
            resources.candidate_task_identity_bytes_per_case,
        ),
        (
            "transform-proposal identity byte ceiling per Case",
            resources.transform_proposal_identity_bytes_per_case,
        ),
        (
            "transform-proposal association ceiling per Case",
            resources.transform_proposal_associations_per_case,
        ),
        (
            "parent-link ceiling per Case",
            resources.parent_links_per_case,
        ),
        (
            "lineage-work ceiling per Case",
            resources.lineage_work_per_case,
        ),
        (
            "record-discovery work ceiling per Case",
            resources.record_phase_work_per_case,
        ),
        (
            "context-alias ceiling per Case",
            resources.context_aliases_per_case,
        ),
        (
            "pending-origin-link ceiling per Case",
            resources.pending_origin_links_per_case,
        ),
        (
            "recursion depth cap per Case",
            resources.depth_limit_per_case,
        ),
    ];
    for (name, range) in budgets {
        write_budget_range(output, name, range)?;
    }
    write_recovery_resource_totals(output, resources)
}

fn write_recovery_resource_totals(
    output: &mut impl Write,
    resources: &RecoveryResourceCoverage,
) -> io::Result<()> {
    let totals = [
        (
            "work",
            resources.work_bytes_charged_total,
            "bytes charged",
            resources.work_bytes_remaining_total,
            "bytes remaining",
        ),
        (
            "retained-index work",
            resources.case_index_work_units_charged_total,
            "units charged",
            resources.case_index_work_units_remaining_total,
            "units remaining",
        ),
        (
            "record-discovery work",
            resources.record_phase_work_charged_total,
            "operations charged",
            resources.record_phase_work_remaining_total,
            "operations remaining",
        ),
        (
            "candidate task-identity bytes",
            resources.candidate_task_identity_bytes_charged_total,
            "charged",
            resources.candidate_task_identity_bytes_remaining_total,
            "remaining",
        ),
        (
            "transform-proposal identity bytes",
            resources.transform_proposal_identity_bytes_charged_total,
            "charged",
            resources.transform_proposal_identity_bytes_remaining_total,
            "remaining",
        ),
        (
            "transform-proposal associations",
            resources.transform_proposal_associations_charged_total,
            "charged",
            resources.transform_proposal_associations_remaining_total,
            "remaining",
        ),
        (
            "parent links",
            resources.parent_links_retained_total,
            "retained",
            resources.parent_links_remaining_total,
            "remaining",
        ),
        (
            "lineage work",
            resources.lineage_work_charged_total,
            "operations charged",
            resources.lineage_work_remaining_total,
            "operations remaining",
        ),
        (
            "context aliases",
            resources.context_aliases_retained_total,
            "retained",
            resources.context_aliases_remaining_total,
            "remaining",
        ),
        (
            "pending origin links",
            resources.pending_origin_links_retained_total,
            "retained",
            resources.pending_origin_links_remaining_total,
            "remaining",
        ),
    ];
    for (name, used, used_label, remaining, remaining_label) in totals {
        writeln!(
            output,
            "Recovery {name} across independent Cases: {used} {used_label}, {remaining} {remaining_label}"
        )?;
    }
    Ok(())
}

fn write_budget_range(
    output: &mut impl Write,
    name: &str,
    range: PerCaseBudgetRange,
) -> io::Result<()> {
    match (range.minimum, range.maximum) {
        (Some(minimum), Some(maximum)) if minimum == maximum => {
            writeln!(output, "Recovery {name}: {minimum}")
        }
        (Some(minimum), Some(maximum)) => {
            writeln!(
                output,
                "Recovery {name}: {minimum} to {maximum} (varies by Case)"
            )
        }
        _ => writeln!(output, "Recovery {name}: not applicable (0 Cases)"),
    }
}

#[cfg(test)]
mod regression_tests {
    use super::{ArtifactProvenance, artifact_packet_summary};
    use l2_workbench::evidence::SourceRange;

    #[test]
    fn artifact_packet_summary_uses_source_ranges_when_node_absent() {
        let provenance = ArtifactProvenance {
            category: String::from("recovered_artifact"),
            case_id: None,
            selected_node_id: None,
            validation_node_id: None,
            extension_node_id: None,
            flow: None,
            supporting_flows: Vec::new(),
            cohort_scope: None,
            node: None,
            description: None,
            selection: None,
            signature_candidates: Vec::new(),
            source_ranges: vec![
                SourceRange {
                    source: String::from("sha256:test"),
                    packet: Some(3),
                    offset: 0,
                    length: 10,
                },
                SourceRange {
                    source: String::from("sha256:test"),
                    packet: Some(4),
                    offset: 0,
                    length: 10,
                },
                SourceRange {
                    source: String::from("sha256:test"),
                    packet: Some(7),
                    offset: 0,
                    length: 10,
                },
            ],
            canonical_origin: serde_json::Value::Null,
        };
        assert_eq!(
            artifact_packet_summary(&provenance),
            ("Packets", String::from("3-4, 7"))
        );
    }
}
