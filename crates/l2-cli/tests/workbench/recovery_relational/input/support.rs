use super::*;

pub(super) struct TinyCohortOutcome {
    pub(super) normal_samples: Vec<(String, Vec<u64>)>,
    pub(super) incremental_metadata_used: usize,
    pub(super) incremental_metadata_disabled: bool,
    pub(super) incremental_cohorts: usize,
    pub(super) metadata_omissions: usize,
}

use crate::workbench::recovery_executor::{
    RecoveryOmission, RecoveryPlan, discovery_input_coverage_complete, normal_policy,
    report_details_complete, search_exhaustive_within_plan, test_support::build_executor,
};

pub(super) fn collect_tiny_cohorts(
    case: &mut Case,
    scan: &FramingDiscoveryPlan,
    first: &RawRelationalRunInput,
    second: &RawRelationalRunInput,
    deep: bool,
) -> Result<TinyCohortOutcome, Box<dyn Error>> {
    let plan = RecoveryPlan::default();
    let mut policy = normal_policy(case)?;
    if deep {
        let mut extra = policy.relational_transform_plan.clone();
        extra.limits.max_total_bytes = 128 * 1024;
        policy.relational_incremental_plan = Some(extra);
    }
    let mut executor = build_executor(case, &plan, &policy)?;
    let peer = PeerCohort {
        endpoints_json: "{}".into(),
        direction: Direction::FirstToSecond,
    };
    for index in 0..8 {
        let scope = format!("{}-{index}", "s".repeat(1024));
        executor.collect_raw_cohort("source", &scope, &peer, &[first, second], scan)?;
    }
    executor.report_incremental_metadata_omission()?;
    if executor
        .relational_samples
        .incremental_metadata_stop
        .is_some()
    {
        assert!(
            executor
                .omissions
                .iter()
                .any(|omission| omission.to_string().contains("for this Case"))
        );
        assert!(!discovery_input_coverage_complete(&executor.omissions));
        assert!(!search_exhaustive_within_plan(&executor.omissions));
        assert!(!report_details_complete(&executor.omissions));
    }
    let normal_samples = executor
        .relational_samples
        .cohorts
        .iter()
        .map(|cohort| {
            let scope = cohort
                .key
                .as_ref()
                .map(|key| key.scope_json.clone())
                .unwrap_or_default();
            (
                scope,
                cohort
                    .active_samples()
                    .map(|sample| sample.node_id)
                    .collect(),
            )
        })
        .collect();
    let metadata_omissions = executor
        .omissions
        .iter()
        .filter(|omission| {
            matches!(
                omission,
                RecoveryOmission::RelationalIncrementalMetadata { reason, .. }
                    if reason == "incremental_metadata_limit"
            )
        })
        .count();
    Ok(TinyCohortOutcome {
        normal_samples,
        incremental_metadata_used: executor.relational_samples.incremental_metadata_used,
        incremental_metadata_disabled: executor
            .relational_samples
            .incremental_metadata_stop
            .is_some(),
        incremental_cohorts: executor.relational_samples.incremental_cohorts.len(),
        metadata_omissions,
    })
}

pub(super) fn input(
    start_known: bool,
) -> Result<(Case, RawRelationalRunInput, RelationalCohortKey), Box<dyn Error>> {
    let mut case = Case::new();
    let episode_node_id = case.add_node("tcp_episode", None, Vec::new(), json!({}))?;
    let node_id = case.add_bytes_node(
        "tcp_byte_run",
        b"captured prefix",
        Vec::new(),
        json!({
            "start_known":start_known,
            "end_observed":false,
        }),
    )?;
    let run = RawRelationalRunInput {
        node_id,
        episode_node_id,
        direction_node_id: episode_node_id,
        session_order: 1,
        stream_offset: 0,
        start_known,
    };
    let key = RelationalCohortKey {
        source_id: "source".into(),
        scope_json: "{}".into(),
        endpoints_json: "{}".into(),
        direction: Direction::FirstToSecond,
        framing_rule_json: "{}".into(),
        schema_json: "{}".into(),
    };
    Ok((case, run, key))
}
