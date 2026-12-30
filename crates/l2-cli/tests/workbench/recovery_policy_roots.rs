//! Planning counts each blob once and context-sensitive work at every source

use super::*;
use serde_json::json;

#[test]
fn repeated_sources_keep_context_work_across_a_policy_spill()
-> Result<(), Box<dyn std::error::Error>> {
    let mut case = Case::new();
    let unique = 4_128usize;
    for i in 0..unique {
        let bytes = (i as u64).to_be_bytes();
        case.add_bytes_node("http_body", &bytes, vec![], json!({}))?;
        case.add_bytes_node("udp_payload", &bytes, vec![], json!({}))?;
        case.add_bytes_node("metadata", &bytes, vec![], json!({}))?;
    }
    case.add_node("http_body", None, vec![], json!({}))?;
    let mut profile = SourceWorkProfile {
        task_work: 0,
        record_phase_work: 0,
        unique_bytes: 0,
        max_candidate_bytes: 0,
    };
    let plan = RecoveryPlan {
        discover_transforms: true,
        discover_framing: true,
        ..RecoveryPlan::default()
    };
    let bounds = CaseScanWorkBounds {
        framing: 0,
        record: 0,
    };
    accumulate_seed_task_work(&case, &plan, bounds, &mut profile)?;
    let tasks = task_templates_for_node(&plan, "http_body", true);
    let extra = task_input_bytes(8, &RecoveryTask::TransformDiscovery)?;
    assert_eq!(profile.unique_bytes, unique * 8);
    assert_eq!(
        profile.task_work,
        unique * (task_input_work(8, &tasks)? + extra)
    );
    Ok(())
}
