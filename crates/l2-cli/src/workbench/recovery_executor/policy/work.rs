use super::profiles::invalid_policy;
use crate::workbench::recovery_executor::{
    FirstNode, RecoveryExecutionError, RecoveryPlan, case_index_memory,
    case_scan::CaseScanWorkBounds,
    framing_discovery::{
        FramingDiscoveryPlan, case_max_cohort_input_bytes, case_work_bound,
        post_framing_record_phase_work_bound,
    },
    record_discovery::{
        RecordDiscoveryPlan, case_max_cohort_input_bytes as record_case_max_input_bytes,
        case_work_bound as record_case_work_bound,
    },
    xor_messages,
};
use l2_workbench::{
    artifact::zip::MAX_ZIP_TOTAL_EXPANDED_BYTES,
    derivation::normalization_work_bound,
    evidence::Case,
    protocol::{ProtocolLimits, RecordSchemaProposalLimits},
    recovery::{
        RecoveryError, RecoveryTask,
        regions::transform_discovery_scan_work_bound,
        xor::{XOR_MAX_CANDIDATES, xor_proposal_scan_work_bound},
    },
};

#[derive(Clone, Copy)]
pub(super) struct SourceWorkProfile {
    pub(super) task_work: usize,
    pub(super) record_phase_work: usize,
    pub(super) unique_bytes: usize,
    pub(super) max_candidate_bytes: usize,
}

pub(in crate::workbench::recovery_executor) fn source_priority(kind: &str) -> Option<(u8, u8)> {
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

pub(in crate::workbench::recovery_executor) fn task_templates_for_node(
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

pub(super) fn source_work_profile(
    case: &Case,
    max_input_bytes: usize,
    framing_plan: &FramingDiscoveryPlan,
    record_plan: &RecordDiscoveryPlan,
    record_limits: RecordSchemaProposalLimits,
    scan_bounds: CaseScanWorkBounds,
) -> Result<SourceWorkProfile, RecoveryExecutionError> {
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
    accumulate_seed_task_work(case, &plan, scan_bounds, &mut profile)?;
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
    scan_bounds: CaseScanWorkBounds,
    profile: &mut SourceWorkProfile,
) -> Result<(), RecoveryExecutionError> {
    // The default plan has no caller-supplied framing rules. All sources
    // share its task templates, but each one contributes context and XOR work
    let mut memory = case_index_memory::new(case.memory_budget())?;
    let mut scheduled = FirstNode::<32>::default();
    for node in case.nodes() {
        let (Some(_), Some(blob_id)) = (source_priority(&node.kind), node.blob.as_deref()) else {
            continue;
        };
        let digest = blob_id
            .strip_prefix("sha256:")
            .and_then(l2_workbench::parse_sha256_digest)
            .ok_or(RecoveryError::InvariantFailure)?;
        let input_length = case
            .blob(blob_id)
            .ok_or_else(|| invalid_policy("a retained byte-source node references no stored blob"))?
            .bytes
            .len();
        let first = scheduled.get(&digest)?.is_none();
        let xor_work =
            xor_source_work(case, node.id, &node.kind, input_length, scan_bounds.framing)?;
        profile.task_work = profile
            .task_work
            .checked_add(xor_work)
            .ok_or(RecoveryError::InvariantFailure)?;
        if first {
            scheduled.insert(digest, node.id, &mut memory)?;
            profile.unique_bytes = profile
                .unique_bytes
                .checked_add(input_length)
                .ok_or_else(|| invalid_policy("unique source byte work cannot be represented"))?;
        }
        for task in task_templates_for_node(plan, &node.kind, true) {
            let context_sensitive = matches!(task, RecoveryTask::TransformDiscovery);
            if !context_sensitive && !first {
                continue;
            }
            profile.task_work = profile
                .task_work
                .checked_add(task_input_bytes(input_length, &task)?)
                .ok_or_else(|| invalid_policy("fundamental source work cannot be represented"))?;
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
    if kind != "tcp_byte_run" || input_length > xor_messages::MAX_XOR_INPUT_BYTES {
        return Ok(0);
    }
    let scan = xor_proposal_scan_work_bound(input_length).ok_or(RecoveryError::InvariantFailure)?;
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
    let projection_bytes = mapped_bytes.min(xor_messages::MAX_PROJECTED_BYTES);
    let execution = input_length
        .checked_mul(xor_messages::XOR_INPUT_WORK_FACTOR)
        .and_then(|bytes| bytes.checked_add(normalization_work_bound(projection_bytes)?))
        .and_then(|bytes| {
            bytes.checked_add(
                projection_bytes.checked_mul(xor_messages::XOR_PUBLICATION_WORK_FACTOR)?,
            )
        })
        .and_then(|bytes| bytes.checked_mul(XOR_MAX_CANDIDATES))
        .ok_or(RecoveryError::InvariantFailure)?;
    let ranges = node.ranges.len().min(xor_messages::MAX_PACKET_MAPPINGS);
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
    let post_framing_record_work = post_framing_record_phase_work_bound(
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

pub(super) fn task_input_work(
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

pub(super) fn checked_work_sum(parts: &[usize]) -> Result<usize, RecoveryExecutionError> {
    parts.iter().try_fold(0_usize, |total, part| {
        total.checked_add(*part).ok_or_else(|| {
            invalid_policy("default work ceiling cannot represent all scheduled passes")
        })
    })
}

#[cfg(test)]
#[path = "../../../../tests/workbench/recovery_policy_roots.rs"]
mod root_tests;
