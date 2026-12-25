use std::{error::Error, mem::size_of};

use l2_workbench::{
    evidence::{Case, Edge, EvidenceStatus},
    job::{MemoryBudget, MemoryError},
};
use serde_json::json;

use super::ArtifactSourceContext;

const SIGNATURES: usize = 1_024;
type TestResult = Result<(), Box<dyn Error>>;

fn case_with_signature_candidates() -> Result<Case, Box<dyn Error>> {
    let mut case = Case::new();
    let input = case.add_bytes_node("record_object", b"small record", Vec::new(), json!({}))?;
    for _ in 0..SIGNATURES {
        case.add_node(
            "file_signature_match",
            None,
            Vec::new(),
            json!({"input_node": input}),
        )?;
    }
    Ok(case)
}

fn case_with_mapping_receipts() -> Result<Case, Box<dyn Error>> {
    let mut case = Case::new();
    let input_blob = case.add_blob(b"input")?;
    let receipt_blob = case.add_blob(b"[]")?;
    for _ in 0..SIGNATURES {
        let input = case.add_node("candidate_object", Some(&input_blob), Vec::new(), json!({}))?;
        let receipt = case.add_node(
            "byte_mapping_receipt",
            Some(&receipt_blob),
            Vec::new(),
            json!({"output_node": input, "representation": "json_blob"}),
        )?;
        case.add_edge(Edge {
            from: input,
            to: receipt,
            relation: "mapped_by".to_owned(),
            status: EvidenceStatus::Observed,
            reason: "The output has a byte mapping receipt".to_owned(),
        })?;
    }
    Ok(case)
}

fn context() -> ArtifactSourceContext {
    ArtifactSourceContext {
        flow: None,
        supporting_flows: Vec::new(),
        cohort_scope: None,
        case_id: None,
        case_scope: json!({"kind": "flow"}),
    }
}

fn retained_context() -> ArtifactSourceContext {
    let mut context = context();
    context.case_id = Some("retained-case".to_owned());
    context
}

fn run_collection(
    case: &Case,
    budget_bytes: u64,
    retained: bool,
) -> Result<(u64, u64, u64), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let mut artifacts = super::super::ArtifactCollection::new(
        temporary.path(),
        super::super::ArtifactLimits::default(),
    )?;
    let budget = MemoryBudget::new(budget_bytes);
    let result = super::super::collect_case_artifacts_with_context(
        &mut artifacts,
        case,
        Some(&budget),
        |_, _| {
            Ok(if retained {
                retained_context()
            } else {
                context()
            })
        },
    );
    let snapshot = budget.snapshot()?;
    assert_eq!(snapshot.used_bytes, 0);
    result?;
    Ok((
        artifacts.coverage().references_selected,
        snapshot.peak_bytes,
        snapshot.used_bytes,
    ))
}

#[test]
fn index_memory_budgets_enforce_limits_and_release_charges() -> TestResult {
    let min_peak = u64::try_from(SIGNATURES * size_of::<&()>())?;
    let signature_case = case_with_signature_candidates()?;
    let mapping_case = case_with_mapping_receipts()?;

    // Insufficient shared memory must fail with MemoryError::Limit and leave 0 bytes used
    for (label, case, retained) in [
        ("signature reference index", &signature_case, true),
        ("mapping receipt index", &mapping_case, false),
    ] {
        let error = run_collection(case, 4 * 1024, retained)
            .err()
            .ok_or_else(|| format!("{label} ignored shared publication memory"))?;
        assert!(
            matches!(
                crate::memory_error::find(error.as_ref()),
                Some(MemoryError::Limit { .. })
            ),
            "{label}: {error}"
        );
    }

    // Sufficient memory and unretained signature cases succeed and release their charges
    let (selected, peak, _) = run_collection(&signature_case, 8 * 1024 * 1024, true)?;
    assert_eq!(selected, 1);
    assert!(peak >= min_peak);

    let (selected, _, _) = run_collection(&signature_case, 4 * 1024, false)?;
    assert_eq!(selected, 1);

    let (selected, peak, _) = run_collection(&mapping_case, 2 * 1024 * 1024, false)?;
    assert_eq!(selected, 0);
    assert!(peak >= min_peak);
    Ok(())
}

#[test]
fn signature_candidates_preserve_case_order_for_each_selected_input() -> TestResult {
    let mut case = Case::new();
    let first = case.add_bytes_node("record_object", b"first", Vec::new(), json!({}))?;
    let second = case.add_bytes_node("record_object", b"second", Vec::new(), json!({}))?;
    let first_a = case.add_node(
        "file_signature_match",
        None,
        Vec::new(),
        json!({"input_node": first}),
    )?;
    let second_a = case.add_node(
        "file_signature_match",
        None,
        Vec::new(),
        json!({"input_node": second}),
    )?;
    let first_b = case.add_node(
        "file_signature_match",
        None,
        Vec::new(),
        json!({"input_node": first}),
    )?;
    let temporary = tempfile::tempdir()?;
    let mut artifacts = super::super::ArtifactCollection::new(
        temporary.path(),
        super::super::ArtifactLimits::default(),
    )?;
    super::super::collect_case_artifacts_with_context(&mut artifacts, &case, None, |_, _| {
        let mut source = context();
        source.case_id = Some("retained-case".to_owned());
        Ok(source)
    })?;
    let mut origins = 0;
    artifacts.visit_artifact_origins(|_, _, origin| {
        origins += 1;
        let ids: Vec<_> = origin
            .signature_candidates
            .iter()
            .map(|node| node.id)
            .collect();
        match origin.selected_node_id {
            Some(id) if id == first => assert_eq!(ids, [first_a, first_b]),
            Some(id) if id == second => assert_eq!(ids, [second_a]),
            _ => return Err("unexpected source node".into()),
        }
        Ok(())
    })?;
    assert_eq!(origins, 2);
    Ok(())
}
