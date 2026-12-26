use crate::recovery::{Harness, TestResult};
use l2_workbench::{
    evidence::Case,
    recovery::{
        RecoveryCoordinator, RecoveryError as Er, RecoveryResourcePolicy, RecoveryTask as T,
    },
};
use serde_json::Value;

pub(super) const MAX_BYTES: usize = 1024 * 1024;

pub(super) const fn cp_policy() -> RecoveryResourcePolicy {
    RecoveryResourcePolicy {
        max_candidates: 20,
        max_frontier: 20,
        max_inputs_per_candidate: 4,
        max_origins_per_candidate: 8,
        max_input_bytes_per_item: 64,
        max_total_input_bytes_per_candidate: 128,
        max_depth: 5,
        max_output_bytes: 64,
        max_work_bytes: 512,
        max_candidate_task_identity_bytes: 16384,
        max_transform_proposal_identity_bytes: 16384,
        max_transform_proposal_associations: 10,
        max_parent_links: 30,
        max_lineage_work: 256,
        max_context_aliases: 100,
        max_pending_origin_links: 30,
    }
}

pub(super) fn cp_harness() -> Harness {
    Harness::with_resources(cp_policy())
}

pub(super) fn restore(case: &Case, encoded: &[u8]) -> Result<RecoveryCoordinator, Er> {
    RecoveryCoordinator::restore(case, cp_policy(), encoded, MAX_BYTES)
}

pub(super) fn capture(coord: &RecoveryCoordinator, case: &Case) -> Result<Vec<u8>, Er> {
    let mut bytes = Vec::new();
    coord.write_checkpoint(case, &mut bytes, MAX_BYTES)?;
    Ok(bytes)
}

pub(super) fn single_queued() -> TestResult<(Harness, u64, Vec<u8>)> {
    let mut h = cp_harness();
    let input = h.node(b"input")?;
    h.q(input, T::EmbeddedDiscovery)?;
    let encoded = capture(&h.coord, &h.case)?;
    Ok((h, input, encoded))
}

pub(super) fn assert_invalid(
    case: &Case,
    original: &Value,
    changes: &[(&str, Value)],
    reason: &str,
) -> TestResult {
    let mut invalid = original.clone();
    for (pointer, value) in changes {
        *invalid
            .pointer_mut(pointer)
            .ok_or("missing checkpoint fixture field")? = value.clone();
    }
    assert!(
        restore(case, &serde_json::to_vec(&invalid)?).is_err(),
        "{reason}"
    );
    Ok(())
}
