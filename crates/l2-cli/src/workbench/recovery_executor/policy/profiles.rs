use super::identity::{
    candidate_task_identity_byte_budget, lineage_work_allowance,
    transform_proposal_identity_byte_budget,
};
use super::work::{
    SourceWorkProfile, checked_work_sum, source_work_profile, task_input_work,
    task_templates_for_node,
};
use crate::{
    arguments::RecoveryProfile,
    workbench::recovery_executor::{
        DecodeBatchLimits, ExpansionLimits, RecoveryExecutionError, RecoveryExecutionPolicy,
        RecoveryPlan,
        case_scan::{
            MAX_ANALYSIS_LINKS, RecordDiscoverySnapshot, ScanAdmission, case_scan_work_bounds,
            preflight_scan,
        },
        framing_discovery::{FramingDiscoveryPlan, collect_plan, scan_work as framing_scan_work},
        model::TransformExplorationBudget,
        record_discovery::{
            apply_input_limits, collect_input_plan as collect_record_plan,
            scan_work as record_scan_work,
        },
    },
};
use l2_workbench::{
    artifact::{
        ArtifactValidationPolicy, EmbeddedDiscoveryLimits, PngLimits,
        zip::{
            MAX_ZIP_DEPTH, MAX_ZIP_ENTRIES, MAX_ZIP_ENTRY_EXPANDED_BYTES,
            MAX_ZIP_TOTAL_EXPANDED_BYTES, ZipArtifactLimits,
        },
    },
    derivation::DerivationLimits,
    evidence::{Case, MAX_BLOB_TOTAL_BYTES, MAX_EDGES, MAX_NODES, MAX_PAGED_EDGES},
    protocol::{
        ProtocolLimits, RecordLimits, RecordSchemaProposalLimits, RelationalParserScope,
        RelationalTransformLimits, RelationalTransformPlan,
    },
    recovery::{
        RecoveryResourcePolicy, RecoveryTask,
        proposals::{TRANSFORM_PROPOSAL_OPERATION_COUNT, TransformProposalBudget},
        regions::{DEFAULT_MAX_TRANSFORM_REGIONS_PER_INPUT, transform_discovery_scan_work_bound},
    },
};
use std::sync::Arc;

#[cfg(test)]
pub(in crate::workbench::recovery_executor) const DEFAULT_MEMORY_LIMIT_BYTES: usize =
    512 * 1024 * 1024;
const FAST_RECORD_MESSAGES: usize = 512;
const FAST_RECORD_CANDIDATES: usize = 256;

struct RelationalProfile {
    cohorts: usize,
    sessions: usize,
    records_per_session: usize,
    marker_bytes: usize,
    marker_offset: usize,
    seed_bytes: usize,
    locator_offset: usize,
    locator_candidates: usize,
    candidates: usize,
    retained_candidates: usize,
    work_bytes: usize,
}

const FAST_RELATIONAL_PROFILE: RelationalProfile = RelationalProfile {
    cohorts: 16,
    sessions: 8,
    records_per_session: 64,
    marker_bytes: 1,
    marker_offset: 4,
    seed_bytes: 16,
    locator_offset: 8,
    locator_candidates: 1_024,
    candidates: 8_192,
    retained_candidates: 32,
    work_bytes: 16 * 1024 * 1024,
};

const DEEP_RELATIONAL_PROFILE: RelationalProfile = RelationalProfile {
    cohorts: 512,
    sessions: 64,
    records_per_session: 512,
    marker_bytes: 4,
    marker_offset: 16,
    seed_bytes: 64,
    locator_offset: 32,
    locator_candidates: 32_768,
    candidates: 262_144,
    retained_candidates: 128,
    work_bytes: 256 * 1024 * 1024,
};

pub(super) fn invalid_policy(message: &str) -> RecoveryExecutionError {
    RecoveryExecutionError::InvalidPolicy(message.to_owned())
}

fn clamp_all(fields: &mut [&mut usize], limit: usize) {
    for field in fields {
        **field = (**field).min(limit);
    }
}

fn run_preflight_scan<T>(
    bound: usize,
    label: &str,
    scan: impl FnOnce() -> Result<(T, usize), RecoveryExecutionError>,
) -> Result<T, RecoveryExecutionError> {
    match preflight_scan(bound, bound, scan)? {
        ScanAdmission::Scanned { value, .. } => Ok(value),
        ScanAdmission::Exhausted { .. } => Err(RecoveryExecutionError::InvalidPolicy(format!(
            "{label} scan allowance was not available during policy sizing"
        ))),
    }
}

#[cfg(test)]
pub(in crate::workbench::recovery_executor) fn normal_policy(
    case: &Case,
) -> Result<RecoveryExecutionPolicy, RecoveryExecutionError> {
    size_policy(case, RecordSchemaProposalLimits::default())
}

fn size_policy(
    case: &Case,
    record_schema_proposal_limits: RecordSchemaProposalLimits,
) -> Result<RecoveryExecutionPolicy, RecoveryExecutionError> {
    let decode_work_bytes = DerivationLimits::default().max_work_bytes;
    let max_input_bytes = case
        .blobs()
        .iter()
        .map(|blob| blob.bytes.len())
        .max()
        .unwrap_or_default()
        .max(MAX_ZIP_TOTAL_EXPANDED_BYTES);
    let scan_bounds = case_scan_work_bounds(case)?;
    let framing_discovery_plan =
        run_preflight_scan(scan_bounds.framing, "framing discovery", || {
            let plan = collect_plan(case, ProtocolLimits::default())?;
            let work = framing_scan_work(&plan);
            Ok((Arc::new(plan), work))
        })?;
    let record_discovery_plan = run_preflight_scan(scan_bounds.record, "record discovery", || {
        let plan = collect_record_plan(case)?;
        let work = record_scan_work(&plan);
        Ok((Arc::new(plan), work))
    })?;
    let record_discovery_snapshot =
        Arc::new(RecordDiscoverySnapshot::new(case, record_discovery_plan));
    let sized_record_discovery_plan = apply_input_limits(
        (*record_discovery_snapshot.plan).clone(),
        record_schema_proposal_limits,
    )?;
    let source_work = source_work_profile(
        case,
        max_input_bytes,
        &framing_discovery_plan,
        &sized_record_discovery_plan,
        record_schema_proposal_limits,
        scan_bounds,
    )?;
    build_execution_policy(
        max_input_bytes,
        decode_work_bytes,
        source_work,
        framing_discovery_plan,
        record_discovery_snapshot,
        record_schema_proposal_limits,
        RelationalTransformPlan::default(),
    )
}

pub(in crate::workbench::recovery_executor) fn policy_for_profile(
    case: &Case,
    profile: RecoveryProfile,
    memory_limit_bytes: u64,
) -> Result<RecoveryExecutionPolicy, RecoveryExecutionError> {
    let memory_limit = usize::try_from(memory_limit_bytes).unwrap_or(usize::MAX);
    if memory_limit == 0 {
        return Err(invalid_policy("recovery memory limit must be positive"));
    }

    // Size the plan before computing work bounds so post-framing scans and
    // restored jobs use the same ceilings as the executor
    let mut limits = RecordSchemaProposalLimits::default();
    if profile != RecoveryProfile::Fast {
        // Budget two lists of input IDs per potential survivor. Keep seven
        // eighths for source data, parser state, queued work and reports
        let row_bytes = 2 * size_of::<u64>() * limits.discovery.max_survivors;
        let rows = memory_limit / 8 / row_bytes;
        limits.discovery.max_messages = rows.clamp(limits.discovery.max_messages, MAX_NODES);
        // A pair may need a 512-byte proposal entry. Allow at most 1/128 of
        // memory for those entries, with an independent CPU ceiling
        let pairs = memory_limit / 128 / 512;
        limits.max_pair_checks = pairs.clamp(limits.max_pair_checks, MAX_NODES);
    }
    let mut policy = size_policy(case, limits)?;
    if case.relationship_limit() == MAX_PAGED_EDGES {
        // Multiple tasks can share a node. The queue grows on demand and
        // holds one ID per admitted candidate, never a second payload copy
        policy.resources.max_frontier = policy.resources.max_candidates;
    } else if profile != RecoveryProfile::Fast {
        // Keep the existing small-job ceiling. Allow one extra queue slot per
        // 16 KiB of capacity up to the total number of admissible tasks
        let resources = &mut policy.resources;
        resources.max_frontier =
            (memory_limit / (16 * 1024)).clamp(resources.max_frontier, resources.max_candidates);
    }
    if profile == RecoveryProfile::Deep {
        policy.relational_transform_plan = relational_plan_for_profile(
            RecoveryProfile::Normal,
            &mut policy.record_schema_proposal_limits,
        );
        policy.relational_incremental_plan = Some(relational_plan_for_profile(
            RecoveryProfile::Deep,
            &mut policy.record_schema_proposal_limits,
        ));
    } else {
        policy.relational_transform_plan =
            relational_plan_for_profile(profile, &mut policy.record_schema_proposal_limits);
    }
    policy.prefer_native_framing = profile == RecoveryProfile::Fast;
    apply_memory_limit(&mut policy, memory_limit);
    Ok(policy)
}

const fn apply_relational_profile(
    limits: &mut RelationalTransformLimits,
    profile: &RelationalProfile,
) {
    limits.max_cohorts = profile.cohorts;
    limits.max_sessions = profile.sessions;
    limits.max_records_per_session = profile.records_per_session;
    limits.max_marker_bytes = profile.marker_bytes;
    limits.max_marker_offset = profile.marker_offset;
    limits.max_seed_bytes = profile.seed_bytes;
    limits.max_locator_offset = profile.locator_offset;
    limits.max_locator_candidates = profile.locator_candidates;
    limits.max_candidates = profile.candidates;
    limits.max_retained_candidates = profile.retained_candidates;
    limits.max_work_bytes = profile.work_bytes;
}

fn relational_plan_for_profile(
    profile: RecoveryProfile,
    record_limits: &mut RecordSchemaProposalLimits,
) -> RelationalTransformPlan {
    let mut relational = RelationalTransformPlan {
        parser_scope: RelationalParserScope::AcrossSessions,
        ..RelationalTransformPlan::default()
    };
    match profile {
        RecoveryProfile::Fast => {
            apply_relational_profile(&mut relational.limits, &FAST_RELATIONAL_PROFILE);
            record_limits.discovery.max_messages = record_limits
                .discovery
                .max_messages
                .min(FAST_RECORD_MESSAGES);
            clamp_all(
                &mut [
                    &mut record_limits.discovery.max_candidates,
                    &mut record_limits.discovery.max_survivors,
                    &mut record_limits.max_field_checks_per_domain,
                    &mut record_limits.max_pair_checks,
                    &mut record_limits.max_length_checks,
                ],
                FAST_RECORD_CANDIDATES,
            );
        }
        RecoveryProfile::Normal => relational.limits.max_retained_candidates = 64,
        RecoveryProfile::Deep => {
            apply_relational_profile(&mut relational.limits, &DEEP_RELATIONAL_PROFILE);
        }
    }
    relational
}

fn apply_memory_limit(policy: &mut RecoveryExecutionPolicy, memory_limit: usize) {
    limit_relational_plan(&mut policy.relational_transform_plan, memory_limit);
    if let Some(plan) = &mut policy.relational_incremental_plan {
        limit_relational_plan(plan, memory_limit);
    }
    clamp_all(
        &mut [
            &mut policy.resources.max_output_bytes,
            &mut policy.artifact_validation_policy.max_input_bytes,
            &mut policy.artifact_validation_policy.png_limits.max_input_bytes,
            &mut policy
                .artifact_validation_policy
                .zip_limits
                .max_archive_bytes,
            &mut policy
                .artifact_validation_policy
                .zip_limits
                .max_entry_expanded_bytes,
            &mut policy
                .artifact_validation_policy
                .zip_limits
                .max_total_expanded_bytes,
            &mut policy.derivation_limits.max_input_bytes,
            &mut policy.derivation_limits.max_output_bytes,
            &mut policy.decode_batch_limits.total_input_bytes,
            &mut policy.decode_batch_limits.total_output_bytes,
            &mut policy.record_limits.max_input_bytes,
            &mut policy.record_limits.max_output_bytes,
            &mut policy
                .record_schema_proposal_limits
                .discovery
                .record_limits
                .max_input_bytes,
            &mut policy
                .record_schema_proposal_limits
                .discovery
                .record_limits
                .max_output_bytes,
            &mut policy.embedded_limits.max_scan_bytes,
            &mut policy.expansion_limits.retained_bytes,
        ],
        memory_limit,
    );
}

fn limit_relational_plan(plan: &mut RelationalTransformPlan, memory_limit: usize) {
    // The memory allowance bounds retained transform samples and materialized outputs
    let limits = &mut plan.limits;
    limits.max_cohorts = limits.max_cohorts.min((memory_limit / (128 * 1024)).max(1));
    limits.max_record_bytes = limits.max_record_bytes.min(memory_limit);
    limits.max_total_bytes = limits.max_total_bytes.min((memory_limit / 4).max(1));
    limits.max_locator_candidates = limits
        .max_locator_candidates
        .min((memory_limit / 128).max(1));
    limits.max_retained_candidates = limits
        .max_retained_candidates
        .min((memory_limit / 8_192).max(1));
    limits.max_work_bytes = limits
        .max_work_bytes
        .min(memory_limit.saturating_mul(8).max(1));
}

fn execution_resource_budgets(
    max_input_bytes: usize,
    decode_work_bytes: usize,
    source_work: SourceWorkProfile,
) -> Result<(RecoveryResourcePolicy, usize, usize), RecoveryExecutionError> {
    let max_output_bytes = MAX_ZIP_TOTAL_EXPANDED_BYTES;
    let default_plan = RecoveryPlan {
        discover_transforms: true,
        discover_framing: true,
        discover_records: true,
        ..RecoveryPlan::default()
    };
    let max_scan_work_bytes_per_input = transform_discovery_scan_work_bound(max_input_bytes)
        .ok_or_else(|| invalid_policy("transform proposal scan allowance cannot be represented"))?;
    let embedded_child_tasks = task_templates_for_node(&default_plan, "embedded_artifact", true);
    let expanded_child_tasks = task_templates_for_node(&default_plan, "archive_member", true);
    let max_work_bytes = default_work_allowance(
        source_work,
        decode_work_bytes,
        max_output_bytes,
        task_input_work(max_output_bytes, &embedded_child_tasks)?,
        task_input_work(max_output_bytes, &expanded_child_tasks)?,
        &embedded_child_tasks,
        &expanded_child_tasks,
    )?;
    let parent_task_multiplicity = embedded_child_tasks
        .len()
        .max(expanded_child_tasks.len())
        .checked_add(transform_proposal_capacity()?)
        .ok_or_else(|| {
            invalid_policy("recovery parent-link allowance exceeds this platform's address space")
        })?;
    let resources = default_resource_policy(
        max_input_bytes,
        source_work.max_candidate_bytes,
        max_output_bytes,
        max_work_bytes,
        embedded_child_tasks.len().max(expanded_child_tasks.len()),
        parent_task_multiplicity,
    )?;
    Ok((resources, max_work_bytes, max_scan_work_bytes_per_input))
}

fn build_execution_policy(
    max_input_bytes: usize,
    decode_work_bytes: usize,
    source_work: SourceWorkProfile,
    framing_discovery_plan: Arc<FramingDiscoveryPlan>,
    record_discovery_snapshot: Arc<RecordDiscoverySnapshot>,
    record_schema_proposal_limits: RecordSchemaProposalLimits,
    relational_transform_plan: RelationalTransformPlan,
) -> Result<RecoveryExecutionPolicy, RecoveryExecutionError> {
    let (resources, max_work_bytes, max_scan_work_bytes_per_input) =
        execution_resource_budgets(max_input_bytes, decode_work_bytes, source_work)?;
    let (embedded_limits, artifact_validation_policy) =
        default_artifact_limits(max_input_bytes, MAX_ZIP_TOTAL_EXPANDED_BYTES);
    let mut record_limits = RecordLimits {
        max_input_bytes,
        ..RecordLimits::default()
    };
    record_limits.max_output_bytes = record_limits
        .max_output_bytes
        .min(resources.max_output_bytes);
    Ok(RecoveryExecutionPolicy {
        prefer_native_framing: false,
        temporary_parent: std::env::temp_dir(),
        resources,
        derivation_limits: DerivationLimits {
            max_input_bytes,
            ..DerivationLimits::default()
        },
        decode_batch_limits: DecodeBatchLimits {
            items: 1,
            total_input_bytes: max_input_bytes,
            total_work_bytes: max_work_bytes,
            total_output_bytes: resources.max_output_bytes,
            total_report_bytes: MAX_BLOB_TOTAL_BYTES,
        },
        record_limits,
        expansion_limits: ExpansionLimits {
            depth: resources.max_depth,
            objects: MAX_NODES,
            input_bytes: max_input_bytes,
            archive_entries: MAX_ZIP_ENTRIES,
            member_bytes: MAX_ZIP_ENTRY_EXPANDED_BYTES,
            zip_work_bytes: MAX_ZIP_TOTAL_EXPANDED_BYTES,
            retained_bytes: resources.max_output_bytes,
        },
        embedded_limits,
        artifact_validation_policy,
        transform_exploration: TransformExplorationBudget {
            proposal_budget: TransformProposalBudget {
                max_candidates: TRANSFORM_PROPOSAL_OPERATION_COUNT,
                max_reports: TRANSFORM_PROPOSAL_OPERATION_COUNT,
            },
            max_scan_work_bytes_per_input,
        },
        framing_discovery_plan: Some(framing_discovery_plan),
        record_discovery_snapshot: Some(record_discovery_snapshot),
        record_schema_proposal_limits,
        relational_transform_plan,
        relational_incremental_plan: None,
        record_phase_work_limit: source_work.record_phase_work,
    })
}

fn default_artifact_limits(
    max_input_bytes: usize,
    zip_work_bytes: usize,
) -> (EmbeddedDiscoveryLimits, ArtifactValidationPolicy) {
    let png_limits = PngLimits {
        max_input_bytes,
        ..PngLimits::default()
    };
    let zip_limits = ZipArtifactLimits {
        max_archive_bytes: max_input_bytes,
        ..ZipArtifactLimits::default()
    };
    (
        EmbeddedDiscoveryLimits {
            max_scan_bytes: max_input_bytes,
            max_validation_attempts: MAX_ZIP_ENTRIES,
            max_candidates: MAX_ZIP_ENTRIES,
            png_limits,
            zip_limits,
            max_zip_operation_expanded_bytes: zip_work_bytes,
        },
        ArtifactValidationPolicy {
            max_input_bytes,
            png_limits,
            zip_limits: ZipArtifactLimits {
                max_total_expanded_bytes: zip_work_bytes,
                ..zip_limits
            },
            ..ArtifactValidationPolicy::default()
        },
    )
}

pub(in crate::workbench::recovery_executor) fn transform_proposal_capacity()
-> Result<usize, RecoveryExecutionError> {
    DEFAULT_MAX_TRANSFORM_REGIONS_PER_INPUT
        .checked_add(1)
        .and_then(|region_count| region_count.checked_mul(TRANSFORM_PROPOSAL_OPERATION_COUNT))
        .ok_or_else(|| invalid_policy("transform proposal capacity cannot be represented"))
}

fn default_work_allowance(
    source: SourceWorkProfile,
    decode_work_bytes: usize,
    max_output_bytes: usize,
    embedded_child_input_work: usize,
    expanded_child_input_work: usize,
    embedded_child_tasks: &[RecoveryTask],
    expanded_child_tasks: &[RecoveryTask],
) -> Result<usize, RecoveryExecutionError> {
    let parser_work = |tasks: &[RecoveryTask], expected: &RecoveryTask| {
        if tasks.contains(expected) {
            max_output_bytes
        } else {
            0
        }
    };
    checked_work_sum(&[
        source.task_work,
        source.record_phase_work,
        decode_work_bytes,
        source.unique_bytes,
        source.unique_bytes,
        embedded_child_input_work,
        expanded_child_input_work,
        parser_work(embedded_child_tasks, &RecoveryTask::EmbeddedDiscovery),
        parser_work(expanded_child_tasks, &RecoveryTask::RecursiveExpansion),
        MAX_ZIP_TOTAL_EXPANDED_BYTES,
        MAX_ZIP_TOTAL_EXPANDED_BYTES,
        MAX_ZIP_TOTAL_EXPANDED_BYTES,
    ])
}

fn default_resource_policy(
    max_input_bytes: usize,
    max_total_input_bytes: usize,
    max_output_bytes: usize,
    max_work_bytes: usize,
    tasks_per_node: usize,
    parent_task_multiplicity: usize,
) -> Result<RecoveryResourcePolicy, RecoveryExecutionError> {
    let max_depth = MAX_ZIP_DEPTH;
    // A negative check consumes a task identity but produces no evidence node
    // Keep the live frontier bounded independently of completed task history
    let max_candidates = MAX_NODES
        .checked_mul(tasks_per_node)
        .ok_or_else(|| invalid_policy("recovery candidate allowance overflow"))?;
    // Keep the same frozen plan in either backend. A graph may now carry
    // more distinct single-task inputs than the legacy multi-task estimate
    // Candidate identities and lineage work below use this same bound
    #[cfg(target_pointer_width = "64")]
    let max_candidates = max_candidates.max(Case::MAX_PAGED_NODES);
    // One evidence relationship may feed several independent recovery operations
    let max_parent_links = MAX_ANALYSIS_LINKS
        .checked_mul(parent_task_multiplicity)
        .ok_or_else(|| {
            invalid_policy("recovery parent-link allowance exceeds this platform's address space")
        })?;
    let max_context_aliases = MAX_NODES
        .checked_mul(parent_task_multiplicity)
        .ok_or_else(|| {
            invalid_policy("recovery context-alias allowance exceeds this platform's address space")
        })?;
    let max_transform_proposal_associations = MAX_NODES
        .checked_mul(TRANSFORM_PROPOSAL_OPERATION_COUNT)
        .ok_or_else(|| {
            invalid_policy(
                "transform-proposal association allowance exceeds this platform's address space",
            )
        })?
        .min(MAX_EDGES);
    Ok(RecoveryResourcePolicy {
        max_candidates,
        max_frontier: MAX_NODES,
        max_inputs_per_candidate: MAX_NODES,
        max_origins_per_candidate: MAX_NODES,
        max_input_bytes_per_item: max_input_bytes,
        max_total_input_bytes_per_candidate: max_total_input_bytes,
        max_depth,
        max_output_bytes,
        max_work_bytes,
        max_candidate_task_identity_bytes: candidate_task_identity_byte_budget(max_candidates)?,
        max_transform_proposal_identity_bytes: transform_proposal_identity_byte_budget(
            max_transform_proposal_associations,
        )?,
        max_transform_proposal_associations,
        max_parent_links,
        max_lineage_work: lineage_work_allowance(max_candidates, max_parent_links, max_depth)?,
        max_context_aliases,
        max_pending_origin_links: MAX_ANALYSIS_LINKS,
    })
}

pub(in crate::workbench::recovery_executor) fn resolve_policy(
    mut policy: RecoveryExecutionPolicy,
) -> Result<RecoveryExecutionPolicy, RecoveryExecutionError> {
    if policy.expansion_limits.depth != policy.resources.max_depth {
        return Err(invalid_policy(
            "expansion depth must equal the coordinator's absolute maximum depth",
        ));
    }
    clamp_all(
        &mut [
            &mut policy.derivation_limits.max_output_bytes,
            &mut policy.decode_batch_limits.total_output_bytes,
            &mut policy.record_limits.max_output_bytes,
            &mut policy.expansion_limits.retained_bytes,
        ],
        policy.resources.max_output_bytes,
    );
    Ok(policy)
}
