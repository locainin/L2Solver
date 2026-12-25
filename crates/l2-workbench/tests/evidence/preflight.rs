use super::TestResult;
use l2_workbench::evidence::{
    Case, EvidenceError, MAX_NODE_DETAILS_BYTES, MAX_TOTAL_DETAILS_BYTES,
};
use serde_json::json;

#[test]
fn raw_and_aggregate_node_details_reject_oversized_payloads() -> TestResult {
    let mut single = Case::new();
    single.add_node("observation", None, Vec::new(), json!({}))?;
    let oversized = format!("{{{}}}", " ".repeat(MAX_NODE_DETAILS_BYTES));
    let doc = String::from_utf8(single.to_json()?)?
        .replace("\"details\":{}", &format!("\"details\":{oversized}"));
    assert!(matches!(
        Case::from_json(doc.as_bytes()),
        Err(EvidenceError::NodeDetailsTooLarge { .. })
    ));

    let mut many = Case::new();
    for _ in 0..=(MAX_TOTAL_DETAILS_BYTES / MAX_NODE_DETAILS_BYTES) {
        many.add_node("observation", None, Vec::new(), json!({}))?;
    }
    let bounded = format!("{{{}}}", " ".repeat(MAX_NODE_DETAILS_BYTES - 2));
    let doc = String::from_utf8(many.to_json()?)?
        .replace("\"details\":{}", &format!("\"details\":{bounded}"));
    assert!(matches!(
        Case::from_json(doc.as_bytes()),
        Err(EvidenceError::TotalDetailsTooLarge { .. })
    ));
    Ok(())
}
