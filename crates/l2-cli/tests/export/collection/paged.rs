//! Publication consumes one bounded selection at a time from the sealed graph

use super::super::{ArtifactCollection, ArtifactLimits};
use super::{
    ArtifactSourceContext, collect_case_artifacts_with_context,
    collect_graph_artifacts_with_context,
};
use l2_workbench::{
    evidence::{Case, DiskGraph, Node},
    job::{Job, MemoryBudget},
};
use serde_json::{Value, json};
use std::error::Error;

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

fn context() -> ArtifactSourceContext {
    ArtifactSourceContext {
        flow: None,
        supporting_flows: Vec::new(),
        cohort_scope: None,
        case_id: Some("test-case".into()),
        case_scope: json!({"kind":"flow"}),
    }
}

fn origins(artifacts: &mut ArtifactCollection) -> Result<Vec<Value>> {
    let mut result = Vec::new();
    artifacts.visit_artifact_origins(|name, length, origin| {
        result.push(json!([name, length, origin]));
        Ok(())
    })?;
    Ok(result)
}

#[test]
fn disk_selection_preserves_origin_order_and_references() -> Result {
    let dir = tempfile::tempdir()?;
    let other = tempfile::tempdir()?;
    let mut memory = ArtifactCollection::new(dir.path(), ArtifactLimits::default())?;
    let mut disk = ArtifactCollection::new(other.path(), ArtifactLimits::default())?;
    let mut case = Case::new();
    let body = case.add_bytes_node(
        "http_body",
        b"alpha",
        Vec::new(),
        json!({"status":"complete","framing_complete":true}),
    )?;
    case.add_node(
        "file_signature_match",
        None,
        Vec::new(),
        json!({"input_node":body}),
    )?;
    for value in [b"first", b"other", b"first"] {
        case.add_bytes_node(
            "record_object",
            value,
            Vec::new(),
            json!({"input_node":body}),
        )?;
    }
    collect_case_artifacts_with_context(&mut memory, &case, None, |_, _| Ok(context()))?;
    let root = tempfile::tempdir()?;
    let mut graph = DiskGraph::create(&root.path().join("graph.sqlite"))?;
    graph.transaction(|b| b.append_case(&case))?;
    graph.verify()?;
    let budget = MemoryBudget::new(8 << 20);
    collect_graph_artifacts_with_context(&mut disk, &graph, Some(&budget), None, &mut |_, _| {
        Ok(context())
    })?;
    let actual = origins(&mut disk)?;
    assert_eq!(actual.len(), 4);
    assert_eq!(actual, origins(&mut memory)?);
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn disk_selection_reaches_a_node_beyond_case_capacity() -> Result {
    let root = tempfile::tempdir()?;
    let mut case = Case::new();
    let blob = case.add_blob(b"final record")?;
    case.add_node("fixture", Some(&blob), Vec::new(), json!({}))?;
    let mut graph = DiskGraph::create(&root.path().join("graph.sqlite"))?;
    graph.transaction(|b| b.append_case(&case))?;
    graph.transaction(|batch| {
        let mut node = Node {
            id: 1,
            kind: "filler".into(),
            blob: None,
            ranges: Vec::new(),
            details: json!({}),
        };
        for id in 2..=65_536 {
            node.id = id;
            batch.add_node(&node)?;
        }
        node.id = 65_537;
        node.kind = "record_object".into();
        node.blob = Some(blob);
        batch.add_node(&node)
    })?;
    graph.verify()?;
    let temp = tempfile::tempdir()?;
    let mut output = ArtifactCollection::new(temp.path(), ArtifactLimits::default())?;
    let budget = MemoryBudget::new(8 << 20);
    let job = Job::new("cancelled disk projection");
    job.request_cancel();
    assert!(
        collect_graph_artifacts_with_context(
            &mut output,
            &graph,
            Some(&budget),
            Some(&job),
            &mut |_, _| Ok(context())
        )
        .is_err()
    );
    assert_eq!(output.coverage().references_selected, 0);
    collect_graph_artifacts_with_context(&mut output, &graph, Some(&budget), None, &mut |_, _| {
        Ok(context())
    })?;
    let result = origins(&mut output)?;
    assert_eq!(result.len(), 1);
    assert_eq!(
        result
            .first()
            .and_then(|v| v.pointer("/2/selected_node_id")),
        Some(&json!(65_537))
    );
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}
