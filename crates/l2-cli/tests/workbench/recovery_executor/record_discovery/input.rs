use super::*;
use crate::workbench::recovery_executor::{
    case_input::ParentObservation, lookup_fixture as fixture,
};
use std::error::Error;

type TestResult<T> = Result<T, Box<dyn Error>>;

struct FrameGraph {
    case: Case,
    input: u64,
    receipt: u64,
    frame: u64,
    report: u64,
}

fn frame_graph() -> TestResult<FrameGraph> {
    let mut case = Case::new();
    let input = case.add_node("tcp_byte_run", None, Vec::new(), json!({}))?;
    let receipt = case.add_node("framing_receipt", None, Vec::new(), json!({}))?;
    let frame = case.add_node("custom_protocol_frame", None, Vec::new(), json!({}))?;
    let report = case.add_node("framing_report", None, Vec::new(), json!({}))?;
    fixture::link(
        &mut case,
        receipt,
        frame,
        "materialized",
        EvidenceStatus::Observed,
    )?;
    fixture::link(
        &mut case,
        report,
        receipt,
        "framing_rule_selected_from",
        EvidenceStatus::Observed,
    )?;
    fixture::link(
        &mut case,
        input,
        receipt,
        "framing_tested_by",
        EvidenceStatus::Observed,
    )?;
    Ok(FrameGraph {
        case,
        input,
        receipt,
        frame,
        report,
    })
}

fn index(case: &Case) -> TestResult<(EdgeIndex, usize)> {
    Ok(index_edges(case, None)?)
}

#[test]
fn native_collection_skips_completed_derived_frames_but_counts_every_edge() -> TestResult<()> {
    let mut graph = frame_graph()?;
    for _ in 0..1024 {
        let derived = graph
            .case
            .add_node("custom_protocol_frame", None, Vec::new(), json!({}))?;
        fixture::link(
            &mut graph.case,
            graph.receipt,
            derived,
            "materialized",
            EvidenceStatus::Observed,
        )?;
    }
    let (all, work) = index(&graph.case)?;
    let (native, sparse_work) = index_edges(&graph.case, Some(&[graph.frame]))?;
    assert_eq!(sparse_work, work);
    assert_eq!(native.receipt_parents_by_frame.len(), 1);
    assert_eq!(
        native.receipt_parents_by_frame.get(&graph.frame),
        all.receipt_parents_by_frame.get(&graph.frame)
    );
    assert_eq!(
        native.selection_report_parents_by_receipt,
        all.selection_report_parents_by_receipt
    );
    assert_eq!(
        native.framing_input_link_counts,
        all.framing_input_link_counts
    );
    let (empty, excluded_work) = index_edges(&graph.case, Some(&[]))?;
    assert_eq!(excluded_work, work);
    assert!(empty.receipt_parents_by_frame.is_empty());
    assert!(empty.selection_report_parents_by_receipt.is_empty());
    assert!(empty.framing_input_link_counts.is_empty());
    Ok(())
}

#[test]
fn unrelated_edges_do_not_allocate_record_link_tables_but_still_count_as_scan_work()
-> TestResult<()> {
    let mut case = Case::new();
    fixture::unrelated_edges(&mut case, "supports", 4_096)?;
    let (indexed, work) = index(&case)?;
    assert_eq!(indexed.receipt_parents_by_frame.capacity(), 0);
    assert_eq!(indexed.selection_report_parents_by_receipt.capacity(), 0);
    assert_eq!(indexed.framing_input_link_counts.capacity(), 0);
    assert!(work > case.edge_count());
    Ok(())
}

#[test]
fn record_link_capacity_tracks_relevant_keys_and_preserves_duplicate_observations() -> TestResult<()>
{
    let mut graph = frame_graph()?;
    let (baseline, _) = index(&graph.case)?;
    fixture::unrelated_edges(&mut graph.case, "supports", 4_096)?;
    fixture::link(
        &mut graph.case,
        graph.receipt,
        graph.frame,
        "materialized",
        EvidenceStatus::Hypothesis,
    )?;
    fixture::link(
        &mut graph.case,
        graph.input,
        graph.receipt,
        "framing_tested_by",
        EvidenceStatus::Observed,
    )?;
    fixture::link(
        &mut graph.case,
        graph.input,
        graph.receipt,
        "framing_tested_by",
        EvidenceStatus::Hypothesis,
    )?;
    let (indexed, _) = index(&graph.case)?;
    assert_eq!(
        indexed.receipt_parents_by_frame.capacity(),
        baseline.receipt_parents_by_frame.capacity()
    );
    assert_eq!(
        indexed.selection_report_parents_by_receipt.capacity(),
        baseline.selection_report_parents_by_receipt.capacity()
    );
    assert_eq!(
        indexed.framing_input_link_counts.capacity(),
        baseline.framing_input_link_counts.capacity()
    );
    assert_eq!(
        indexed.receipt_parents_by_frame.get(&graph.frame),
        Some(&ParentObservation::Ambiguous)
    );
    assert_eq!(
        indexed
            .selection_report_parents_by_receipt
            .get(&graph.receipt),
        Some(&ParentObservation::Unique(
            graph.report,
            EvidenceStatus::Observed
        ))
    );
    assert_eq!(
        indexed
            .framing_input_link_counts
            .get(&(graph.input, graph.receipt)),
        Some(&2)
    );
    Ok(())
}

#[test]
fn parent_summaries_match_ordered_receipts_across_spill() -> TestResult<()> {
    let mut graph = frame_graph()?;
    let single = graph
        .case
        .add_node("framing_receipt", None, vec![], json!({}))?;
    fixture::link(
        &mut graph.case,
        graph.input,
        single,
        "framing_rule_selected_from",
        EvidenceStatus::Hypothesis,
    )?;
    fixture::link(
        &mut graph.case,
        single,
        graph.input,
        "materialized",
        EvidenceStatus::Observed,
    )?;
    for _ in 0..8_192 {
        fixture::link(
            &mut graph.case,
            graph.receipt,
            graph.frame,
            "materialized",
            EvidenceStatus::Observed,
        )?;
        fixture::link(
            &mut graph.case,
            graph.report,
            graph.receipt,
            "framing_rule_selected_from",
            EvidenceStatus::Observed,
        )?;
    }
    let (indexed, work) = index(&graph.case)?;
    // Compare the bounded representation against direct enumeration of every occurrence
    let retained = graph.case.edges()?;
    let expected_work: usize = retained
        .iter()
        .map(|edge| edge.relation.len() + edge.reason.len() + 17)
        .sum();
    assert_eq!(work, expected_work);
    for (relation, parents) in [
        ("materialized", &indexed.receipt_parents_by_frame),
        (
            "framing_rule_selected_from",
            &indexed.selection_report_parents_by_receipt,
        ),
    ] {
        assert_eq!(parents.len(), 2);
        for node in graph.case.nodes() {
            let matching: Vec<_> = retained
                .iter()
                .filter(|edge| edge.relation == relation && edge.to == node.id)
                .collect();
            let expected = match matching.as_slice() {
                [] => None,
                [edge] => Some(ParentObservation::Unique(edge.from, edge.status)),
                _ => Some(ParentObservation::Ambiguous),
            };
            assert_eq!(parents.get(&node.id).copied(), expected);
        }
    }
    Ok(())
}
