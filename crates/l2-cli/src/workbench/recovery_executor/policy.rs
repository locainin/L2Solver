use super::model::TransformExplorationBudget;
use super::{
    DecodeBatchLimits, ExpansionLimits, RecoveryExecutionError, RecoveryExecutionPolicy,
    RecoveryPlan,
    case_scan::{
        CaseScanWorkBounds, RecordDiscoverySnapshot, ScanAdmission, case_scan_work_bounds,
        preflight_scan,
    },
    framing_discovery::{
        FramingDiscoveryPlan, case_max_cohort_input_bytes, case_work_bound, collect_plan,
    },
    record_discovery::{
        RecordDiscoveryPlan, apply_input_limits,
        case_max_cohort_input_bytes as record_case_max_input_bytes,
        case_work_bound as record_case_work_bound, collect_input_plan as collect_record_plan,
    },
};
use crate::arguments::RecoveryProfile;
use l2_workbench::artifact::zip::{
    MAX_ZIP_DEPTH, MAX_ZIP_ENTRIES, MAX_ZIP_ENTRY_EXPANDED_BYTES, MAX_ZIP_TOTAL_EXPANDED_BYTES,
    ZipArtifactLimits,
};
use l2_workbench::{
    artifact::{ArtifactValidationPolicy, EmbeddedDiscoveryLimits, PngLimits},
    derivation::DerivationLimits,
    evidence::{Case, MAX_BLOB_TOTAL_BYTES, MAX_EDGES, MAX_NODES},
    measurement::LengthMeaning,
    protocol::{
        ByteField, ByteOrder, FramingKind, IntegerField, ProtocolLimits, RecordCount,
        RecordLengthMeaning, RecordLimits, RecordSchema, RecordSchemaProposalLimits,
        RelationalParserScope, RelationalTransformLimits, RelationalTransformPlan,
    },
    recovery::{
        RecoveryError, RecoveryResourcePolicy, RecoveryTask,
        proposals::{
            TRANSFORM_PROPOSAL_OPERATION_COUNT, TransformProposalBudget,
            transform_proposal_operations,
        },
        regions::{DEFAULT_MAX_TRANSFORM_REGIONS_PER_INPUT, transform_discovery_scan_work_bound},
    },
};
use std::{collections::HashMap, sync::Arc};

#[cfg(test)]
pub(super) const DEFAULT_MEMORY_LIMIT_BYTES: usize = 512 * 1024 * 1024;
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

fn invalid_policy(message: &str) -> RecoveryExecutionError {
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

pub(super) fn normal_policy(
    case: &Case,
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
            let work = super::framing_discovery::scan_work(&plan);
            Ok((Arc::new(plan), work))
        })?;
    let record_schema_proposal_limits = RecordSchemaProposalLimits::default();
    let record_discovery_plan = run_preflight_scan(scan_bounds.record, "record discovery", || {
        let plan = collect_record_plan(case)?;
        let work = super::record_discovery::scan_work(&plan);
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

pub(super) fn policy_for_profile(
    case: &Case,
    profile: RecoveryProfile,
    memory_limit_bytes: u64,
) -> Result<RecoveryExecutionPolicy, RecoveryExecutionError> {
    let memory_limit = usize::try_from(memory_limit_bytes).unwrap_or(usize::MAX);
    if memory_limit == 0 {
        return Err(invalid_policy("recovery memory limit must be positive"));
    }

    let mut policy = normal_policy(case)?;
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

pub(super) fn transform_proposal_capacity() -> Result<usize, RecoveryExecutionError> {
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
    parent_task_multiplicity: usize,
) -> Result<RecoveryResourcePolicy, RecoveryExecutionError> {
    let max_depth = MAX_ZIP_DEPTH;
    // One evidence relationship may feed several independent recovery operations
    let max_parent_links = MAX_EDGES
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
        max_candidates: MAX_NODES,
        max_frontier: MAX_NODES,
        max_inputs_per_candidate: MAX_NODES,
        max_origins_per_candidate: MAX_NODES,
        max_input_bytes_per_item: max_input_bytes,
        max_total_input_bytes_per_candidate: max_total_input_bytes,
        max_depth,
        max_output_bytes,
        max_work_bytes,
        max_candidate_task_identity_bytes: candidate_task_identity_byte_budget(MAX_NODES)?,
        max_transform_proposal_identity_bytes: transform_proposal_identity_byte_budget(
            max_transform_proposal_associations,
        )?,
        max_transform_proposal_associations,
        max_parent_links,
        max_lineage_work: lineage_work_allowance(MAX_NODES, max_parent_links, max_depth)?,
        max_context_aliases,
        max_pending_origin_links: MAX_EDGES,
    })
}

fn candidate_task_identity_byte_budget(
    max_candidates: usize,
) -> Result<usize, RecoveryExecutionError> {
    static MAX_IDENTITY_BYTES: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let maximum_identity_bytes = if let Some(&value) = MAX_IDENTITY_BYTES.get() {
        value
    } else {
        let value = maximum_task_identity_bytes(&candidate_task_identity_templates())?;
        let _ = MAX_IDENTITY_BYTES.set(value);
        value
    };
    max_candidates
        .checked_mul(maximum_identity_bytes)
        .ok_or_else(|| {
            invalid_policy(
                "candidate task-identity byte allowance exceeds this platform's address space",
            )
        })
}

fn candidate_task_identity_templates() -> Vec<RecoveryTask> {
    let plan = RecoveryPlan {
        discover_transforms: true,
        discover_framing: true,
        discover_records: true,
        ..RecoveryPlan::default()
    };
    let mut tasks = task_templates_for_node(&plan, "tcp_byte_run", true);
    tasks.extend([
        RecoveryTask::FramingDiscovery,
        RecoveryTask::RecordDiscovery,
        RecoveryTask::MaterializeFraming(FramingKind::Delimiter { byte: u8::MAX }),
        RecoveryTask::MaterializeFraming(FramingKind::FixedSize { bytes: usize::MAX }),
    ]);
    let byte_orders = [ByteOrder::BigEndian, ByteOrder::LittleEndian];
    for byte_order in byte_orders {
        for meaning in [LengthMeaning::WholeMessage, LengthMeaning::BytesAfterField] {
            tasks.push(RecoveryTask::MaterializeFraming(
                FramingKind::LengthPrefix {
                    offset: usize::MAX,
                    width: 8,
                    byte_order,
                    meaning,
                },
            ));
        }
    }
    tasks.extend(record_identity_templates(byte_orders));
    tasks.extend(transform_proposal_operations().map(RecoveryTask::transform));
    tasks
}

fn record_identity_templates(byte_orders: [ByteOrder; 2]) -> Vec<RecoveryTask> {
    let length_meanings = [
        RecordLengthMeaning::PayloadBytes,
        RecordLengthMeaning::WholeRecord,
        RecordLengthMeaning::BytesAfterLengthField,
    ];
    let mut tasks = Vec::new();
    for count_order in byte_orders {
        for count in [
            RecordCount::UntilEnd,
            RecordCount::Exact { records: u64::MAX },
            RecordCount::Field {
                field: maximum_integer_field(count_order),
            },
        ] {
            for field_order in byte_orders {
                for length_meaning in length_meanings {
                    tasks.push(RecoveryTask::AssembleRecords(RecordSchema {
                        records_offset: usize::MAX,
                        count,
                        identifier: ByteField {
                            offset: usize::MAX,
                            width: usize::MAX,
                        },
                        sequence: maximum_integer_field(field_order),
                        length: maximum_integer_field(field_order),
                        data_offset: usize::MAX,
                        length_meaning,
                        sequence_base: u64::MAX,
                        terminal_sequence: Some(u64::MAX),
                    }));
                }
            }
        }
    }
    tasks
}

fn transform_proposal_identity_byte_budget(
    max_associations: usize,
) -> Result<usize, RecoveryExecutionError> {
    static MAX_PROPOSAL_IDENTITY_BYTES: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let maximum_identity_bytes = if let Some(&value) = MAX_PROPOSAL_IDENTITY_BYTES.get() {
        value
    } else {
        let tasks: Vec<_> = transform_proposal_operations()
            .map(RecoveryTask::transform)
            .collect();
        let value = maximum_task_identity_bytes(&tasks)?;
        let _ = MAX_PROPOSAL_IDENTITY_BYTES.set(value);
        value
    };
    max_associations
        .checked_mul(maximum_identity_bytes)
        .ok_or_else(|| {
            invalid_policy(
                "transform-proposal identity-byte allowance exceeds this platform's address space",
            )
        })
}

fn maximum_task_identity_bytes(tasks: &[RecoveryTask]) -> Result<usize, RecoveryExecutionError> {
    let mut maximum = None;
    for task in tasks {
        let identity_bytes = serialized_task_identity_bytes(task)?;
        maximum =
            Some(maximum.map_or(identity_bytes, |current: usize| current.max(identity_bytes)));
    }
    maximum.ok_or_else(|| invalid_policy("recovery task identity templates are empty"))
}

fn serialized_task_identity_bytes(task: &RecoveryTask) -> Result<usize, RecoveryExecutionError> {
    serde_json::to_vec(task)
        .map(|identity| identity.len())
        .map_err(|error| {
            RecoveryExecutionError::InvalidPolicy(format!(
                "recovery task identity template could not be encoded: {error}"
            ))
        })
}

const fn maximum_integer_field(byte_order: ByteOrder) -> IntegerField {
    IntegerField {
        offset: usize::MAX,
        width: 8,
        byte_order,
    }
}

#[cfg(test)]
#[path = "../../../tests/workbench/recovery_identity_policy.rs"]
mod identity_budget_tests;

fn lineage_work_allowance(
    max_candidates: usize,
    max_parent_links: usize,
    max_depth: usize,
) -> Result<usize, RecoveryExecutionError> {
    // Reserve one worst-case complete lineage scan per allowed depth layer
    max_candidates
        .checked_mul(3)
        .and_then(|candidate_work| candidate_work.checked_add(max_parent_links.checked_mul(2)?))
        .and_then(|per_layer| per_layer.checked_mul(max_depth.checked_add(1)?))
        .ok_or_else(|| {
            invalid_policy("recovery lineage-work allowance exceeds this platform's address space")
        })
}

pub(super) fn seed_nodes(case: &Case) -> Vec<(u64, String)> {
    let mut nodes: Vec<_> = case
        .nodes()
        .iter()
        .filter_map(|node| {
            Some((
                source_priority(&node.kind)?,
                node.id,
                node.kind.clone(),
                node.blob.as_ref()?.clone(),
            ))
        })
        .collect();
    nodes.sort_by(|left, right| {
        left.0
            .cmp(&right.0)
            .then_with(|| left.3.cmp(&right.3))
            .then_with(|| left.1.cmp(&right.1))
    });
    nodes
        .into_iter()
        .map(|(_, node_id, kind, _)| (node_id, kind))
        .collect()
}

pub(super) fn source_priority(kind: &str) -> Option<(u8, u8)> {
    match kind {
        "imported_source" => Some((0, 0)),
        "http_body" => Some((0, 1)),
        "ftp_data_candidate" => Some((0, 2)),
        "tcp_byte_run" => Some((1, 0)),
        "udp_payload" => Some((2, 0)),
        "udp_trailing_bytes" => Some((2, 1)),
        _ => None,
    }
}

pub(super) fn resolve_policy(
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

pub(super) fn task_templates_for_node(
    plan: &RecoveryPlan,
    kind: &str,
    include_expansion: bool,
) -> Vec<RecoveryTask> {
    let mut tasks: Vec<_> = plan
        .recipes
        .iter()
        .cloned()
        .map(RecoveryTask::Transform)
        .collect();
    if plan.discover_transforms {
        tasks.push(RecoveryTask::TransformDiscovery);
    }
    if kind == "tcp_byte_run" {
        tasks.extend(
            plan.framings
                .iter()
                .cloned()
                .map(RecoveryTask::MaterializeFraming),
        );
    }
    tasks.extend(
        plan.record_schemas
            .iter()
            .cloned()
            .map(RecoveryTask::AssembleRecords),
    );
    tasks.push(RecoveryTask::EmbeddedDiscovery);
    if include_expansion {
        tasks.push(RecoveryTask::RecursiveExpansion);
    }
    tasks.push(RecoveryTask::StructuralValidation);
    let mut unique = Vec::new();
    for task in tasks {
        if !unique.contains(&task) {
            unique.push(task);
        }
    }
    unique
}

fn source_work_profile(
    case: &Case,
    max_input_bytes: usize,
    framing_plan: &FramingDiscoveryPlan,
    record_plan: &RecordDiscoveryPlan,
    record_limits: RecordSchemaProposalLimits,
    scan_bounds: CaseScanWorkBounds,
) -> Result<SourceWorkProfile, RecoveryExecutionError> {
    let node_blobs: HashMap<_, _> = case
        .nodes()
        .iter()
        .filter_map(|node| node.blob.as_deref().map(|blob_id| (node.id, blob_id)))
        .collect();
    let blob_lengths: HashMap<_, _> = case
        .blobs()
        .iter()
        .map(|blob| (blob.id.as_str(), blob.bytes.len()))
        .collect();
    let plan = RecoveryPlan {
        discover_transforms: true,
        discover_framing: true,
        ..RecoveryPlan::default()
    };
    let mut profile = SourceWorkProfile {
        task_work: 0,
        record_phase_work: 0,
        unique_bytes: 0,
        max_candidate_bytes: max_input_bytes
            .max(case_max_cohort_input_bytes(framing_plan)?)
            .max(record_case_max_input_bytes(record_plan)?),
    };
    accumulate_seed_task_work(
        case,
        &plan,
        &node_blobs,
        &blob_lengths,
        scan_bounds,
        &mut profile,
    )?;
    reserve_discovery_phase_work(
        case,
        framing_plan,
        record_plan,
        record_limits,
        scan_bounds,
        &mut profile,
    )?;
    Ok(profile)
}

fn accumulate_seed_task_work(
    case: &Case,
    plan: &RecoveryPlan,
    node_blobs: &HashMap<u64, &str>,
    blob_lengths: &HashMap<&str, usize>,
    scan_bounds: CaseScanWorkBounds,
    profile: &mut SourceWorkProfile,
) -> Result<(), RecoveryExecutionError> {
    let mut scheduled = HashMap::<&str, Vec<RecoveryTask>>::new();
    // Count the same root task identities that the default executor queues
    for (node_id, kind) in seed_nodes(case) {
        let blob_id = node_blobs
            .get(&node_id)
            .copied()
            .ok_or(RecoveryError::UnknownEvidenceNode { node_id })?;
        let input_length = blob_lengths.get(blob_id).copied().ok_or_else(|| {
            invalid_policy("a retained byte-source node references no stored blob")
        })?;
        let scheduled_tasks = scheduled.entry(blob_id).or_default();
        let xor_work = xor_source_work(case, node_id, &kind, input_length, scan_bounds.framing)?;
        profile.task_work = profile
            .task_work
            .checked_add(xor_work)
            .ok_or(RecoveryError::InvariantFailure)?;
        if scheduled_tasks.is_empty() {
            profile.unique_bytes = profile
                .unique_bytes
                .checked_add(input_length)
                .ok_or_else(|| invalid_policy("unique source byte work cannot be represented"))?;
        }
        for task in task_templates_for_node(plan, &kind, true) {
            let context_sensitive = matches!(task, RecoveryTask::TransformDiscovery);
            if !context_sensitive && scheduled_tasks.contains(&task) {
                continue;
            }
            profile.task_work = profile
                .task_work
                .checked_add(task_input_bytes(input_length, &task)?)
                .ok_or_else(|| invalid_policy("fundamental source work cannot be represented"))?;
            if !context_sensitive {
                scheduled_tasks.push(task);
            }
        }
    }
    Ok(())
}

// Reserve optional XOR work only for bounded TCP roots
fn xor_source_work(
    case: &Case,
    node_id: u64,
    kind: &str,
    input_length: usize,
    graph_work: usize,
) -> Result<usize, RecoveryExecutionError> {
    if kind != "tcp_byte_run" || input_length > super::xor_messages::MAX_XOR_INPUT_BYTES {
        return Ok(0);
    }
    let scan = l2_workbench::recovery::xor::xor_proposal_scan_work_bound(input_length)
        .ok_or(RecoveryError::InvariantFailure)?;
    if scan == 0 {
        return Ok(0);
    }
    let node = case.node(node_id).ok_or(RecoveryError::InvariantFailure)?;
    let mapped_bytes = node
        .ranges
        .iter()
        .try_fold(0_usize, |total, range| {
            total.checked_add(usize::try_from(range.length).ok()?)
        })
        .ok_or(RecoveryError::InvariantFailure)?;
    let projection_bytes = mapped_bytes.min(super::xor_messages::MAX_PROJECTED_BYTES);
    let execution = input_length
        .checked_mul(super::xor_messages::XOR_INPUT_WORK_FACTOR)
        .and_then(|bytes| {
            bytes.checked_add(l2_workbench::derivation::normalization_work_bound(
                projection_bytes,
            )?)
        })
        .and_then(|bytes| {
            bytes.checked_add(
                projection_bytes.checked_mul(super::xor_messages::XOR_PUBLICATION_WORK_FACTOR)?,
            )
        })
        .and_then(|bytes| bytes.checked_mul(l2_workbench::recovery::xor::XOR_MAX_CANDIDATES))
        .ok_or(RecoveryError::InvariantFailure)?;
    let ranges = node
        .ranges
        .len()
        .min(super::xor_messages::MAX_PACKET_MAPPINGS);
    let receipt_work = ranges
        .checked_mul(8 * 1024)
        .and_then(|work| work.checked_add(ranges.checked_mul(ranges)?.checked_mul(256)?))
        .ok_or(RecoveryError::InvariantFailure)?;
    scan.checked_add(graph_work)
        .and_then(|work| work.checked_add(receipt_work))
        .and_then(|work| work.checked_add(execution))
        .ok_or_else(|| RecoveryError::InvariantFailure.into())
}

fn reserve_discovery_phase_work(
    case: &Case,
    framing_plan: &FramingDiscoveryPlan,
    record_plan: &RecordDiscoveryPlan,
    record_limits: RecordSchemaProposalLimits,
    scan_bounds: CaseScanWorkBounds,
    profile: &mut SourceWorkProfile,
) -> Result<(), RecoveryExecutionError> {
    let framing_work =
        case_work_bound(framing_plan, ProtocolLimits::default())?.max(scan_bounds.framing);
    profile.task_work = profile
        .task_work
        .checked_add(framing_work)
        .ok_or_else(|| invalid_policy("Case-wide framing discovery work cannot be represented"))?;
    let initial_record_work =
        record_case_work_bound(record_plan, record_limits)?.max(scan_bounds.record);
    let post_framing_record_work = super::framing_discovery::post_framing_record_phase_work_bound(
        case,
        framing_plan,
        ProtocolLimits::default(),
        record_limits,
        MAX_ZIP_TOTAL_EXPANDED_BYTES,
    )?;
    profile.record_phase_work = initial_record_work
        .checked_add(post_framing_record_work)
        .ok_or_else(|| invalid_policy("record discovery phase work cannot be represented"))?;
    Ok(())
}

fn task_input_work(
    bytes_per_input: usize,
    tasks: &[RecoveryTask],
) -> Result<usize, RecoveryExecutionError> {
    tasks.iter().try_fold(0_usize, |total, task| {
        total
            .checked_add(task_input_bytes(bytes_per_input, task)?)
            .ok_or_else(|| invalid_policy("scheduled child input work cannot be represented"))
    })
}

fn task_input_bytes(
    input_bytes: usize,
    task: &RecoveryTask,
) -> Result<usize, RecoveryExecutionError> {
    let assessment_bytes = if matches!(task, RecoveryTask::TransformDiscovery) {
        transform_discovery_scan_work_bound(input_bytes)
            .ok_or_else(|| invalid_policy("transform proposal scan work cannot be represented"))?
    } else {
        0
    };
    input_bytes
        .checked_add(assessment_bytes)
        .ok_or_else(|| invalid_policy("scheduled input work cannot be represented"))
}

fn checked_work_sum(parts: &[usize]) -> Result<usize, RecoveryExecutionError> {
    parts.iter().try_fold(0_usize, |total, part| {
        total.checked_add(*part).ok_or_else(|| {
            invalid_policy("default work ceiling cannot represent all scheduled passes")
        })
    })
}

#[derive(Clone, Copy)]
struct SourceWorkProfile {
    task_work: usize,
    record_phase_work: usize,
    unique_bytes: usize,
    max_candidate_bytes: usize,
}
