use l2_workbench::{
    artifact::{ArtifactResourceOmissionReason, EmbeddedDiscoveryOmissions},
    protocol::RecordError,
    recovery::{RecoveryResource, RecoveryResult, RecoveryTask},
};
use serde_json::Value;
use std::{collections::BTreeMap, fmt};

/// Explicit work or format omissions recorded during one recovery run
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum RecoveryOmission {
    /// A typed coordinator budget prevented work or result retention
    ResourceExhausted {
        task: RecoveryTask,
        input_node_ids: Vec<u64>,
        resource: RecoveryResource,
        limit: usize,
        used: usize,
        requested: usize,
    },
    /// Transform proposal pairs were truncated at the shared association ceiling
    TransformProposalAssociations {
        report_node_id: u64,
        input_node_id: u64,
        used: usize,
        limit: usize,
        requested: usize,
        omitted_count: usize,
    },
    /// Candidate or assessment details omitted from a transform proposal report
    TransformDiscoveryAnalysis {
        input_node_id: u64,
        omitted_candidates: usize,
        omitted_reports: usize,
    },
    /// A bounded XOR hypothesis search examined only part of its candidate space
    XorSearchLimit {
        input_node_id: u64,
        omitted_candidates: usize,
        search_truncated: bool,
        sample_truncated: bool,
    },
    /// A source-backed XOR observation could not be searched or retained
    XorMessageOmission {
        input_node_id: u64,
        omitted: usize,
        reason: std::borrow::Cow<'static, str>,
    },
    /// Frames indexed on disk with no individual downstream analysis
    PagedFrameAnalysis {
        input_node: u64,
        receipt_node: u64,
        analyzed_prefix: usize,
        deferred: usize,
    },
    /// File previews that reached transform search, work or depth limits
    FrameTransformLimit {
        receipt_node: u64,
        first_frame: usize,
        end_frame: usize,
        inconclusive: usize,
    },
    /// The source ranges failed to cover an entire TCP run during materialization
    FramingMappingRejected { input_node: u64 },
    /// TCP runs could not be included in an automatic framing discovery cohort
    FramingDiscoveryInputs {
        source_id: Option<String>,
        omitted_runs: usize,
        reason_counts: BTreeMap<std::borrow::Cow<'static, str>, usize>,
    },
    /// Framing discovery omitted search work or retained report details
    FramingDiscoveryAnalysis {
        source_id: String,
        search_exhaustive_within_plan: bool,
        report_details_complete: bool,
        omitted_candidates: usize,
        omitted_hypothesis_details: usize,
        omitted_candidate_details: usize,
        omitted_alias_candidates: usize,
        detail_incomplete_runs: usize,
        omitted_frame_examples: usize,
    },
    /// The retained framing receipt omitted per-run or hypothesis detail to meet its byte ceiling
    FramingDiscoveryReportDetails {
        source_id: String,
        omitted_input_runs: usize,
        omitted_hypotheses: usize,
    },
    /// Materialized frames were excluded because their provenance was invalid or ambiguous
    RecordDiscoveryInputs {
        source_id: Option<String>,
        omitted_frames: usize,
        reason_counts: BTreeMap<std::borrow::Cow<'static, str>, usize>,
        examples: Vec<Value>,
    },
    /// Validated frames were retained for application but excluded from bounded learning
    RecordDiscoveryLearningSample {
        source_id: Option<String>,
        unsampled_frames: usize,
        reason_counts: BTreeMap<std::borrow::Cow<'static, str>, usize>,
        examples: Vec<Value>,
    },
    /// Record schema proposal or strict validation work was incomplete under selected limits
    RecordDiscoveryAnalysis {
        source_id: String,
        search_exhaustive_within_plan: bool,
        report_details_complete: bool,
        omitted_candidates: Option<usize>,
        omitted_survivors: usize,
        omitted_falsification_examples: usize,
        omitted_field_checks: usize,
        omitted_pair_checks: usize,
        omitted_length_checks: usize,
    },
    /// Additional relational views for this Case were discarded before wider discovery
    RelationalIncrementalMetadata {
        limit: usize,
        reason: std::borrow::Cow<'static, str>,
    },
    /// Relational transform work or report details were bounded or lacked eligible sessions
    RelationalTransformAnalysis {
        source_id: String,
        report_node_id: Option<u64>,
        application_coverage_complete: Option<bool>,
        sessions_available: usize,
        omitted_sessions: usize,
        omitted_samples: usize,
        omitted_rules: usize,
        candidate_limit_remaining: usize,
        locator_candidate_limit_remaining: usize,
        work_bytes_remaining: usize,
        input_coverage_complete: bool,
        search_exhaustive_within_plan: bool,
        report_details_complete: bool,
        reason: Option<std::borrow::Cow<'static, str>>,
    },
    /// Full record discovery frame descriptors and schema details were omitted from the compact summary
    RecordDiscoveryReportDetails {
        source_id: String,
        omitted_input_frames: usize,
        omitted_schema_proposals: usize,
        omitted_surviving_schemas: usize,
        omitted_falsification_details: usize,
    },
    /// Embedded discovery retained less work than its caller-selected limits allowed
    EmbeddedDiscovery {
        input_node_id: u64,
        omissions: EmbeddedDiscoveryOmissions,
    },
    /// Recursive expansion recorded an explicit parser or resource omission
    ArtifactExpansion {
        input_node_id: u64,
        created_node_count: usize,
    },
    /// Structural validation could not complete under its selected policy
    ArtifactValidation {
        input_node_id: u64,
        reason: ArtifactResourceOmissionReason,
    },
    /// A record parser or output limit prevented a complete exact result
    RecordService {
        input_node_ids: Vec<u64>,
        error: RecordError,
    },
    /// One exact record input contradicted the supplied strict schema
    RecordInputRejected {
        input_index: usize,
        input_node_id: u64,
        error: RecordError,
    },
    /// A rejected or incomplete transform slot was excluded from its sibling record batch
    SiblingTransformExcluded {
        input_node_id: u64,
        task: RecoveryTask,
        result: RecoveryResult,
    },
    /// A task stopped at its explicit per-stage work ceiling
    StageWorkLimit {
        task: RecoveryTask,
        input_node_ids: Vec<u64>,
        limit: usize,
        work_bytes: usize,
    },
    /// A recipe stopped at its explicit per-stage output ceiling
    StageOutputLimit {
        task: RecoveryTask,
        input_node_ids: Vec<u64>,
        limit: usize,
        requested: usize,
    },
}

impl fmt::Display for RecoveryOmission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::XorSearchLimit { .. }
            | Self::XorMessageOmission { .. }
            | Self::RecordDiscoveryLearningSample { .. }
            | Self::RelationalIncrementalMetadata { .. }
            | Self::TransformDiscoveryAnalysis { .. } => format_general_discovery_omission(f, self),
            Self::RelationalTransformAnalysis { .. } => {
                format_relational_transform_omission(f, self)
            }
            Self::FrameTransformLimit {
                receipt_node,
                first_frame,
                end_frame,
                inconclusive,
            } => write!(
                f,
                "framing receipt {receipt_node} checked frames [{first_frame}, {end_frame}) and left {inconclusive} transform searches inconclusive"
            ),
            Self::PagedFrameAnalysis {
                input_node,
                receipt_node,
                analyzed_prefix,
                deferred,
            } => write!(
                f,
                "framing receipt {receipt_node} indexed all frames from input {input_node}, checked or scheduled the first {analyzed_prefix} and left {deferred} indexed only"
            ),
            Self::FramingMappingRejected { input_node } => write!(
                f,
                "framing input {input_node} has no complete source mapping, so no frame bytes were retained from this run"
            ),
            Self::FramingDiscoveryInputs { .. }
            | Self::FramingDiscoveryAnalysis { .. }
            | Self::FramingDiscoveryReportDetails { .. } => {
                format_framing_discovery_omission(f, self)
            }
            Self::RecordDiscoveryInputs { .. }
            | Self::RecordDiscoveryAnalysis { .. }
            | Self::RecordDiscoveryReportDetails { .. } => {
                format_record_discovery_omission(f, self)
            }
            Self::ResourceExhausted { .. }
            | Self::TransformProposalAssociations { .. }
            | Self::StageWorkLimit { .. }
            | Self::StageOutputLimit { .. } => format_budget_omission(f, self),
            Self::EmbeddedDiscovery { .. }
            | Self::ArtifactExpansion { .. }
            | Self::ArtifactValidation { .. }
            | Self::RecordService { .. }
            | Self::RecordInputRejected { .. }
            | Self::SiblingTransformExcluded { .. } => format_content_omission(f, self),
        }
    }
}

fn format_general_discovery_omission(
    f: &mut fmt::Formatter<'_>,
    omission: &RecoveryOmission,
) -> fmt::Result {
    match omission {
        RecoveryOmission::XorSearchLimit {
            input_node_id,
            omitted_candidates,
            search_truncated,
            sample_truncated,
        } => write!(
            f,
            "XOR discovery for input node {input_node_id} omitted {omitted_candidates} eligible candidates; search truncated: {search_truncated}; sample truncated: {sample_truncated}"
        ),
        RecoveryOmission::XorMessageOmission {
            input_node_id,
            omitted,
            reason,
        } => write!(
            f,
            "XOR discovery for input node {input_node_id} omitted {omitted} observations or steps ({reason})"
        ),
        RecoveryOmission::RecordDiscoveryLearningSample {
            source_id,
            unsampled_frames,
            reason_counts,
            examples,
        } => write!(
            f,
            "record learning for source {} excluded {unsampled_frames} eligible frame hypotheses from its bounded training sample; all remain available for full schema application; reason counts {reason_counts:?} ({} examples retained)",
            source_id.as_deref().unwrap_or("unresolved"),
            examples.len(),
        ),
        RecoveryOmission::RelationalIncrementalMetadata { limit, reason } => write!(
            f,
            "incremental relational metadata for this Case was omitted ({reason}; budget {limit} bytes)"
        ),
        RecoveryOmission::TransformDiscoveryAnalysis {
            input_node_id,
            omitted_candidates,
            omitted_reports,
        } => write!(
            f,
            "transform discovery for input node {input_node_id} omitted {omitted_candidates} eligible candidates and {omitted_reports} operation assessments"
        ),
        _ => Err(fmt::Error),
    }
}

fn format_relational_transform_omission(
    f: &mut fmt::Formatter<'_>,
    omission: &RecoveryOmission,
) -> fmt::Result {
    let RecoveryOmission::RelationalTransformAnalysis {
        source_id,
        report_node_id,
        application_coverage_complete,
        sessions_available,
        omitted_sessions,
        omitted_samples,
        omitted_rules,
        candidate_limit_remaining,
        locator_candidate_limit_remaining,
        work_bytes_remaining,
        input_coverage_complete,
        search_exhaustive_within_plan,
        report_details_complete,
        reason,
    } = omission
    else {
        return Err(fmt::Error);
    };
    write!(f, "relational analysis for source {source_id}")?;
    if let Some(node) = report_node_id {
        write!(f, " (report node {node})")?;
    }
    let application = match application_coverage_complete {
        Some(true) => "complete",
        Some(false) => "incomplete",
        None => "not started",
    };
    // The public limitations line can be clipped. Put the disposition before the counters
    write!(f, ", application {application}")?;
    if let Some(reason) = reason {
        write!(f, " ({reason})")?;
    }
    write!(
        f,
        ", coverage {}, search {}, report details {}. Available sessions {sessions_available}. Omitted {omitted_sessions} sessions, {omitted_samples} samples and {omitted_rules} supported rules. Remaining budget {candidate_limit_remaining} candidates, {locator_candidate_limit_remaining} locators and {work_bytes_remaining} work bytes",
        if *input_coverage_complete {
            "complete"
        } else {
            "partial"
        },
        if *search_exhaustive_within_plan {
            "exhaustive within plan"
        } else {
            "bounded or incomplete"
        },
        if *report_details_complete {
            "complete"
        } else {
            "compact"
        },
    )
}

fn format_framing_discovery_omission(
    f: &mut fmt::Formatter<'_>,
    omission: &RecoveryOmission,
) -> fmt::Result {
    match omission {
        RecoveryOmission::FramingDiscoveryInputs {
            source_id,
            omitted_runs,
            reason_counts,
        } => write!(
            f,
            "framing discovery for source {} omitted {omitted_runs} TCP runs by reason {reason_counts:?}",
            source_id.as_deref().unwrap_or("unresolved")
        ),
        RecoveryOmission::FramingDiscoveryAnalysis {
            source_id,
            search_exhaustive_within_plan,
            report_details_complete,
            omitted_candidates,
            omitted_hypothesis_details,
            omitted_candidate_details,
            omitted_alias_candidates,
            detail_incomplete_runs,
            omitted_frame_examples,
        } => write!(
            f,
            "framing discovery for source {source_id} searched {} of its plan; report detail retention was {} ({omitted_candidates} candidates not evaluated, {omitted_hypothesis_details} hypothesis details, {omitted_candidate_details} candidate details, {omitted_alias_candidates} alias references, and {omitted_frame_examples} frame previews omitted across {detail_incomplete_runs} runs)",
            if *search_exhaustive_within_plan {
                "all"
            } else {
                "part"
            },
            if *report_details_complete {
                "complete"
            } else {
                "incomplete"
            }
        ),
        RecoveryOmission::FramingDiscoveryReportDetails {
            source_id,
            omitted_input_runs,
            omitted_hypotheses,
        } => write!(
            f,
            "framing discovery report for source {source_id} omitted details for {omitted_input_runs} runs and {omitted_hypotheses} hypotheses to fit its byte limit"
        ),
        _ => Err(fmt::Error),
    }
}

fn format_record_discovery_omission(
    f: &mut fmt::Formatter<'_>,
    omission: &RecoveryOmission,
) -> fmt::Result {
    match omission {
        RecoveryOmission::RecordDiscoveryInputs {
            source_id,
            omitted_frames,
            reason_counts,
            examples,
        } => {
            let omitted_examples = omitted_frames
                .checked_sub(examples.len())
                .ok_or(fmt::Error)?;
            write!(
                f,
                "record discovery for source {} omitted {omitted_frames} frames with reason counts {reason_counts:?} ({} examples retained, {omitted_examples} examples not retained)",
                source_id.as_deref().unwrap_or("unresolved"),
                examples.len()
            )
        }
        RecoveryOmission::RecordDiscoveryAnalysis {
            source_id,
            search_exhaustive_within_plan,
            report_details_complete,
            omitted_candidates,
            omitted_survivors,
            omitted_falsification_examples,
            omitted_field_checks,
            omitted_pair_checks,
            omitted_length_checks,
        } => write!(
            f,
            "record discovery for source {source_id} searched {} of its plan and retained {} report details ({} schema candidates, {omitted_survivors} survivors, {omitted_falsification_examples} falsifications, {omitted_field_checks} field, {omitted_pair_checks} pair, and {omitted_length_checks} length checks omitted)",
            if *search_exhaustive_within_plan {
                "all"
            } else {
                "part"
            },
            if *report_details_complete {
                "all"
            } else {
                "some"
            },
            omitted_candidates.map_or_else(|| "an unknown number of".to_owned(), |c| c.to_string())
        ),
        RecoveryOmission::RecordDiscoveryReportDetails {
            source_id,
            omitted_input_frames,
            omitted_schema_proposals,
            omitted_surviving_schemas,
            omitted_falsification_details,
        } => write!(
            f,
            "record discovery report for source {source_id} retained compact frame references and omitted {omitted_input_frames} full input-frame descriptors, {omitted_schema_proposals} proposal detail sets, {omitted_surviving_schemas} survivor details, and {omitted_falsification_details} falsification details"
        ),
        _ => Err(fmt::Error),
    }
}

// Render the reason before unbounded ID lists so bounded text reports keep the cause
fn format_budget_omission(f: &mut fmt::Formatter<'_>, omission: &RecoveryOmission) -> fmt::Result {
    match omission {
        RecoveryOmission::ResourceExhausted {
            task,
            input_node_ids,
            resource,
            limit,
            used,
            requested,
        } => write!(
            f,
            "{} stopped at the {} limit {limit} (used {used}, requested {requested}) for {} input nodes {input_node_ids:?}",
            task_label(task),
            resource_label(*resource),
            input_node_ids.len()
        ),
        RecoveryOmission::TransformProposalAssociations {
            report_node_id,
            input_node_id,
            used,
            limit,
            requested,
            omitted_count,
        } => write!(
            f,
            "transform proposal report {report_node_id} on input node {input_node_id} retained {used} of {limit} associations before omitting {omitted_count} proposal pairs (request size {requested})"
        ),
        RecoveryOmission::StageWorkLimit {
            task,
            input_node_ids,
            limit,
            work_bytes,
        } => write!(
            f,
            "{} used {work_bytes} bytes and reached the stage work limit {limit} for {} input nodes {input_node_ids:?}",
            task_label(task),
            input_node_ids.len()
        ),
        RecoveryOmission::StageOutputLimit {
            task,
            input_node_ids,
            limit,
            requested,
        } => write!(
            f,
            "{} requested {requested} output bytes and reached the stage output limit {limit} for {} input nodes {input_node_ids:?}",
            task_label(task),
            input_node_ids.len()
        ),
        _ => Err(fmt::Error),
    }
}

fn format_content_omission(f: &mut fmt::Formatter<'_>, omission: &RecoveryOmission) -> fmt::Result {
    match omission {
        RecoveryOmission::EmbeddedDiscovery {
            input_node_id,
            omissions,
        } => write!(
            f,
            "embedded discovery on input node {input_node_id} was partial ({} candidates omitted, {} validations omitted, {} ZIP entry-count limits, unscanned range: {})",
            omissions.output_candidate_count,
            omissions.unvalidated_candidate_count,
            omissions.zip_entry_count_limited,
            omissions.unscanned_range.is_some()
        ),
        RecoveryOmission::ArtifactExpansion {
            input_node_id,
            created_node_count,
        } => write!(
            f,
            "recursive artifact expansion on input node {input_node_id} was partial after retaining {created_node_count} nodes"
        ),
        RecoveryOmission::ArtifactValidation {
            input_node_id,
            reason,
        } => write!(
            f,
            "structural validation on input node {input_node_id} was omitted ({reason:?})"
        ),
        RecoveryOmission::RecordService {
            input_node_ids,
            error,
        } => write!(
            f,
            "record assembly was omitted ({error}) for {} input nodes {input_node_ids:?}",
            input_node_ids.len()
        ),
        RecoveryOmission::RecordInputRejected {
            input_index,
            input_node_id,
            error,
        } => write!(
            f,
            "record input {input_index} (node {input_node_id}) was excluded by the strict schema ({error})"
        ),
        RecoveryOmission::SiblingTransformExcluded {
            input_node_id,
            task,
            result,
        } => write!(
            f,
            "{} on sibling input node {input_node_id} produced no record-batch output ({})",
            task_label(task),
            result_label(result)
        ),
        _ => Err(fmt::Error),
    }
}

const fn result_label(result: &RecoveryResult) -> &'static str {
    match result {
        RecoveryResult::ObservedValidation { .. } => "validated",
        RecoveryResult::Derived { .. } => "derived",
        RecoveryResult::Hypothesis { .. } => "unresolved",
        RecoveryResult::Rejected { .. } => "rejected",
        RecoveryResult::Unsupported => "unsupported",
        RecoveryResult::Omitted => "omitted",
        RecoveryResult::ResourceExhausted { .. } => "resource limit",
    }
}

const fn task_label(task: &RecoveryTask) -> &'static str {
    match task {
        RecoveryTask::Transform(_) => "transform",
        RecoveryTask::TransformDiscovery => "transform discovery",
        RecoveryTask::MaterializeFraming(_) => "framing materialization",
        RecoveryTask::AssembleRecords(_) => "record assembly",
        RecoveryTask::EmbeddedDiscovery => "embedded discovery",
        RecoveryTask::RecursiveExpansion => "recursive artifact expansion",
        RecoveryTask::StructuralValidation => "structural validation",
        RecoveryTask::FramingDiscovery => "framing discovery",
        RecoveryTask::RecordDiscovery => "record discovery",
        RecoveryTask::RelationalTransformDiscovery => "relational transform discovery",
        RecoveryTask::RelationalTransformDiscoveryIncremental => {
            "incremental relational transform discovery"
        }
    }
}

const fn resource_label(resource: RecoveryResource) -> &'static str {
    match resource {
        RecoveryResource::CandidateCount => "candidate count",
        RecoveryResource::FrontierCount => "pending queue",
        RecoveryResource::InputCount => "input count",
        RecoveryResource::OriginCount => "origin count",
        RecoveryResource::InputBytesPerItem => "input byte",
        RecoveryResource::TotalInputBytes => "total input byte",
        RecoveryResource::OutputBytes => "output byte",
        RecoveryResource::WorkBytes => "work byte",
        RecoveryResource::TransformProposalAssociations => "transform-proposal association",
        RecoveryResource::CandidateTaskIdentityBytes => "candidate task-identity byte",
        RecoveryResource::TransformProposalIdentityBytes => "transform-proposal identity byte",
        RecoveryResource::EvidenceEdges => "evidence edge",
        RecoveryResource::EvidenceNodes => "evidence node",
        RecoveryResource::EvidenceBlobs => "evidence blob",
        RecoveryResource::EvidenceBlobBytes => "evidence blob byte",
        RecoveryResource::EvidenceTotalDetailsBytes => "evidence details byte",
        RecoveryResource::EvidenceSourceRanges => "evidence source range",
        RecoveryResource::EvidenceLimitations => "evidence limitation",
        RecoveryResource::MemoryBytes => "live memory byte",
        RecoveryResource::ParentLinks => "parent link",
        RecoveryResource::LineageWork => "lineage and queue-entry work unit",
        RecoveryResource::RecursionDepth => "recursion depth",
        RecoveryResource::ContextAliases => "context alias",
        RecoveryResource::PendingOriginLinks => "pending origin link",
    }
}
