use super::*;
use l2_workbench::evidence::{Edge, EvidenceStatus};
use serde_json::json;

#[test]
fn relational_record_validation_reads_only_matching_frame_parents()
-> Result<(), Box<dyn std::error::Error>> {
    let mut case = Case::new();
    let report = case.add_node("report", None, vec![], json!({}))?;
    let mut frame = |order| {
        case.add_node(
            "relational_decoded_frame",
            None,
            vec![],
            json!({
                "relational_decoded_frame": true,
                "relational_parser_format": "Png",
                "expected_session_orders": [1,2],
                "relational_report_node_id": report,
                "relational_candidate_index": 7,
                "session_order": order,
            }),
        )
    };
    let first = frame(1)?;
    let second = frame(2)?;
    let link = |from, to, relation: &str, status| Edge {
        from,
        to,
        relation: relation.to_owned(),
        status,
        reason: "retained input".to_owned(),
    };
    // An unrelated prefix crosses the live spill threshold before validation
    for _ in 0..16_385 {
        case.add_edge(link(first, report, "supports", EvidenceStatus::Observed))?;
    }
    let mut inputs = Vec::new();
    for index in 0..24 {
        let kind = if index % 2 == 0 {
            "record_candidate"
        } else {
            "record_object"
        };
        let input = case.add_node(kind, None, vec![], json!({}))?;
        inputs.push(input);
        case.add_edge(link(
            second,
            input,
            "assembled_from",
            EvidenceStatus::Hypothesis,
        ))?;
        case.add_edge(link(
            first,
            input,
            "candidate_from",
            EvidenceStatus::Observed,
        ))?;
        case.add_edge(link(
            first,
            input,
            "candidate_from",
            EvidenceStatus::Observed,
        ))?;
        case.add_edge(link(report, input, "mapped_by", EvidenceStatus::Observed))?;
        case.add_edge(link(
            input,
            report,
            "candidate_from",
            EvidenceStatus::Observed,
        ))?;
    }
    for input in inputs {
        let matched = relational_record_artifact(&case, input, ArtifactValidationFormat::Png)?
            .ok_or("lost frame provenance")?;
        assert_eq!(matched.input_frame_node_ids, [first, second]);
        assert_eq!(matched.report_node_id, report);
        assert_eq!(matched.candidate_index, 7);
        assert_eq!(matched.expected_session_orders, [1, 2]);
    }
    Ok(())
}
