use super::collect_plan;
use crate::workbench::recovery_executor::test_support;
use l2_workbench::{
    evidence::{Case, Edge, EvidenceStatus},
    protocol::ProtocolLimits,
};
use serde_json::json;
use std::error::Error;

const RUN_BYTES: &[u8] = b"one|two|";

#[cfg(target_pointer_width = "64")]
#[test]
fn post_framing_scan_covers_both_storage_backends() -> Result<(), Box<dyn Error>> {
    use l2_workbench::protocol::RecordSchemaProposalLimits;

    // An empty framing plan isolates the allowance for scanning future evidence
    let mut case = Case::new();
    let limits = ProtocolLimits::default();
    let plan = collect_plan(&case, limits)?;
    let bound = |case: &Case, output| {
        super::post_framing_record_phase_work_bound(
            case,
            &plan,
            limits,
            RecordSchemaProposalLimits::default(),
            output,
        )
    };
    let output = 1 << 20;
    let legacy = bound(&case, output)?;
    case.enable_paged_relationships();
    let paged = bound(&case, output)?;
    // This allowance enters the retained decoding receipt, even for tiny inputs
    assert_eq!(paged, legacy);
    // Every output blob and two complete node detail scans must fit the plan
    assert!(paged >= case.blob_count_limit() * output + 2 * case.details_limit());
    assert!(bound(&case, usize::MAX).is_err());
    Ok(())
}

fn framing_case() -> Result<(Case, String, u64), Box<dyn Error>> {
    let mut case = Case::new();
    let source = case.add_source(
        "identity-test.pcap",
        "capture",
        1_000_000,
        &l2_workbench::sha256(b"identity-test capture"),
        None,
    )?;
    let run = add_tcp_run(&mut case, &source, 1, RUN_BYTES)?;
    Ok((case, source, run))
}

fn add_tcp_run(
    case: &mut Case,
    source: &str,
    first_packet: u64,
    bytes: &[u8],
) -> Result<u64, Box<dyn Error>> {
    let endpoints = json!([
        {"address":"endpoint-a","port":1000},
        {"address":"endpoint-b","port":2000}
    ]);
    let (_, _, run) = test_support::add_tcp_run(
        case,
        source,
        "identity-test",
        &endpoints,
        first_packet,
        bytes,
        true,
    )?;
    Ok(run)
}

#[test]
fn unrelated_appended_nodes_blobs_and_edges_keep_the_plan_current() -> Result<(), Box<dyn Error>> {
    let (mut case, _, _) = framing_case()?;
    let plan = collect_plan(&case, ProtocolLimits::default())?;
    assert!(plan.matches_case(&case)?);

    case.add_blob(b"unrelated retained bytes")?;
    let unrelated = case.add_node("unrelated_evidence", None, Vec::new(), json!({}))?;
    case.add_edge(Edge {
        from: unrelated,
        to: unrelated,
        relation: "contains".to_owned(),
        status: EvidenceStatus::Observed,
        reason: "Unrelated evidence does not affect framing inputs".to_owned(),
    })?;

    assert!(plan.matches_case(&case)?);
    Ok(())
}

#[test]
fn appended_tcp_run_invalidates_the_plan() -> Result<(), Box<dyn Error>> {
    let (mut case, source, _) = framing_case()?;
    let plan = collect_plan(&case, ProtocolLimits::default())?;

    add_tcp_run(&mut case, &source, 2, b"red|blue|")?;

    assert!(!plan.matches_case(&case)?);
    Ok(())
}

#[test]
fn appended_contains_edge_for_a_retained_run_invalidates_the_plan() -> Result<(), Box<dyn Error>> {
    let (mut case, _, run) = framing_case()?;
    let plan = collect_plan(&case, ProtocolLimits::default())?;
    let competing_direction = case.add_node("tcp_direction", None, Vec::new(), json!({}))?;

    case.add_edge(Edge {
        from: competing_direction,
        to: run,
        relation: "contains".to_owned(),
        status: EvidenceStatus::Observed,
        reason: "A second parent changes run ancestry".to_owned(),
    })?;

    assert!(!plan.matches_case(&case)?);
    Ok(())
}

#[test]
fn appended_contains_edge_for_a_retained_direction_invalidates_the_plan()
-> Result<(), Box<dyn Error>> {
    let (mut case, _, run) = framing_case()?;
    let plan = collect_plan(&case, ProtocolLimits::default())?;
    let direction = case
        .edges()?
        .iter()
        .find(|edge| edge.to == run && edge.relation == "contains")
        .map(|edge| edge.from)
        .ok_or("TCP run has no direction parent")?;
    let competing_episode = case.add_node("tcp_episode", None, Vec::new(), json!({}))?;

    case.add_edge(Edge {
        from: competing_episode,
        to: direction,
        relation: "contains".to_owned(),
        status: EvidenceStatus::Observed,
        reason: "A second parent changes direction ancestry".to_owned(),
    })?;

    assert!(!plan.matches_case(&case)?);
    Ok(())
}

#[test]
fn appended_native_application_receipt_invalidates_the_coverage_plan() -> Result<(), Box<dyn Error>>
{
    let (mut case, _, run) = framing_case()?;
    let plan = collect_plan(&case, ProtocolLimits::default())?;
    let checks = case.add_node(
        "application_checks",
        None,
        Vec::new(),
        json!({
            "http":{"status":"incomplete","messages":1,"unparsed":[],"budget_omissions":[]},
            "start_known":true,
            "end_observed":false
        }),
    )?;
    let message = case.add_node(
        "http_message_candidate",
        None,
        Vec::new(),
        json!({
            "range":{"offset":0,"length":8},
            "status":"complete",
            "framing":{"kind":"content_length","expected":0}
        }),
    )?;
    case.add_edge(Edge {
        from: run,
        to: checks,
        relation: "tested_by".to_owned(),
        status: EvidenceStatus::Observed,
        reason: "Native application coverage was recorded".to_owned(),
    })?;
    case.add_edge(Edge {
        from: run,
        to: message,
        relation: "parsed_as".to_owned(),
        status: EvidenceStatus::Hypothesis,
        reason: "A complete native message was recorded".to_owned(),
    })?;

    assert!(!plan.matches_case(&case)?);
    Ok(())
}

#[test]
fn a_rewound_case_does_not_match_a_plan_from_after_the_rewind() -> Result<(), Box<dyn Error>> {
    let (mut case, _, _) = framing_case()?;
    let mut plan_after_append = None;
    let transaction_result = case.transaction(|case| -> Result<(), Box<dyn Error>> {
        case.add_node("unrelated_evidence", None, Vec::new(), json!({}))?;
        plan_after_append = Some(collect_plan(case, ProtocolLimits::default())?);
        Err("force the transaction to rewind the appended node".into())
    });

    assert!(transaction_result.is_err());
    let plan_after_append = plan_after_append.ok_or("transaction did not collect a plan")?;
    assert!(!plan_after_append.matches_case(&case)?);
    Ok(())
}

#[test]
fn a_different_case_with_identical_contents_and_counts_invalidates_the_plan()
-> Result<(), Box<dyn Error>> {
    let (case, _, _) = framing_case()?;
    let plan = collect_plan(&case, ProtocolLimits::default())?;
    let cloned = case.try_clone()?;
    let serialized = case.to_json()?;
    let deserialized = Case::from_json(&serialized)?;

    assert_eq!(case.nodes().len(), cloned.nodes().len());
    assert_eq!(case.edge_count(), cloned.edge_count());
    assert_eq!(case.blobs().len(), cloned.blobs().len());
    assert_eq!(case.nodes().len(), deserialized.nodes().len());
    assert_eq!(case.edge_count(), deserialized.edge_count());
    assert_eq!(case.blobs().len(), deserialized.blobs().len());
    assert!(plan.matches_case(&case)?);
    assert!(!plan.matches_case(&cloned)?);
    assert!(!plan.matches_case(&deserialized)?);
    Ok(())
}
