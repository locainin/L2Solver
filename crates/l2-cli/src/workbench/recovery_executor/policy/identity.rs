use super::profiles::invalid_policy;
use super::work::task_templates_for_node;
use crate::workbench::recovery_executor::{RecoveryExecutionError, RecoveryPlan};
use l2_workbench::{
    measurement::LengthMeaning,
    protocol::{
        ByteField, ByteOrder, FramingKind, IntegerField, RecordCount, RecordLengthMeaning,
        RecordSchema,
    },
    recovery::{RecoveryTask, proposals::transform_proposal_operations},
};

pub(super) fn candidate_task_identity_byte_budget(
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

pub(super) fn candidate_task_identity_templates() -> Vec<RecoveryTask> {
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

pub(super) fn transform_proposal_identity_byte_budget(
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

pub(super) fn maximum_task_identity_bytes(
    tasks: &[RecoveryTask],
) -> Result<usize, RecoveryExecutionError> {
    let mut maximum = None;
    for task in tasks {
        let identity_bytes = serialized_task_identity_bytes(task)?;
        maximum =
            Some(maximum.map_or(identity_bytes, |current: usize| current.max(identity_bytes)));
    }
    maximum.ok_or_else(|| invalid_policy("recovery task identity templates are empty"))
}

pub(super) fn serialized_task_identity_bytes(
    task: &RecoveryTask,
) -> Result<usize, RecoveryExecutionError> {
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

pub(super) fn lineage_work_allowance(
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
