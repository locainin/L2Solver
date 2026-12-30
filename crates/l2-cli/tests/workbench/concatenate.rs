use super::support::run;
use l2_workbench::evidence::{Case, EvidenceStatus, MAX_NODE_DETAILS_BYTES, Node};
use serde_json::{Value, json};
use std::error::Error;

#[test]
fn concatenate_explicit_repeats_output_ranges() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let first = case.add_bytes_node("decoded_part", b"ab", Vec::new(), json!({}))?;
    let second = case.add_bytes_node("decoded_part", b"cde", Vec::new(), json!({}))?;

    let result = join(&case, &[first, second, first])?;
    let object = object(&result)?;
    assert_eq!(retained(&result, object)?, b"abcdeab");
    assert_eq!(
        object.details.pointer("/parts/0/output_offset"),
        Some(&json!(0))
    );
    assert_eq!(
        object.details.pointer("/parts/1/output_offset"),
        Some(&json!(2))
    );
    assert_eq!(
        object.details.pointer("/parts/2/output_offset"),
        Some(&json!(5))
    );
    assert_eq!(
        result
            .edges()?
            .iter()
            .filter(|edge| edge.to == object.id && edge.relation == "concatenated_into")
            .count(),
        3
    );
    Ok(())
}

#[test]
fn concatenate_output_above_explicit_budget() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let first = case.add_bytes_node("decoded_part", b"abc", Vec::new(), json!({}))?;
    let second = case.add_bytes_node("decoded_part", b"def", Vec::new(), json!({}))?;

    let output = run(
        &[
            "concatenate",
            "-",
            "--node",
            &first.to_string(),
            "--node",
            &second.to_string(),
            "--max-output-bytes",
            "5",
        ],
        &case.to_json()?,
    )?;

    assert!(!output.status.success());
    assert_eq!(output.stdout.as_slice(), b"");
    assert!(String::from_utf8_lossy(&output.stderr).contains("maximum is 5"));
    Ok(())
}

fn join(case: &Case, ids: &[u64]) -> Result<Case, Box<dyn Error>> {
    let ids = ids.iter().map(u64::to_string).collect::<Vec<_>>();
    let mut args = vec!["concatenate", "-"];
    for id in &ids {
        args.extend(["--node", id]);
    }
    let output = run(&args, &case.to_json()?)?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(Case::from_json(&output.stdout)?)
}

fn object(case: &Case) -> Result<&Node, Box<dyn Error>> {
    case.nodes()
        .iter()
        .rev()
        .find(|node| node.kind == "concatenated_object")
        .ok_or_else(|| "missing joined object".into())
}

fn retained<'a>(case: &'a Case, node: &Node) -> Result<&'a [u8], Box<dyn Error>> {
    let id = node.blob.as_deref().ok_or("missing blob reference")?;
    Ok(&case.blob(id).ok_or("missing retained bytes")?.bytes)
}

#[test]
fn large_join_preserves_every_receipt_interval() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let mut ids = Vec::new();
    for i in 0..65_u8 {
        let bytes = vec![i; 1024 + usize::from(i)];
        ids.push(case.add_bytes_node("part", &bytes, vec![], Value::Null)?);
    }
    // The caller can request a different order and repeat a node outside the preview
    ids.reverse();
    ids.push(*ids.first().ok_or("missing part")?);
    for count in [15, 16, 65, 66] {
        let selected = ids.get(..count).ok_or("missing inputs")?;
        let result = join(&case, selected)?;
        let joined = object(&result)?;
        let receipt_id = joined
            .details
            .get("receipt_node")
            .and_then(Value::as_u64)
            .ok_or("receipt id")?;
        let receipt = result.node(receipt_id).ok_or("missing receipt")?;
        assert_eq!(receipt.kind, "concatenation_receipt");
        assert!(result.has_edge(receipt_id, joined.id, "describes", EvidenceStatus::Observed)?);
        let record: Value = serde_json::from_slice(retained(&result, receipt)?)?;
        let parts = record
            .get("parts")
            .and_then(Value::as_array)
            .ok_or("receipt parts")?;
        let preview = joined
            .details
            .get("parts")
            .and_then(Value::as_array)
            .ok_or("preview")?;
        assert_eq!(parts.len(), count);
        assert!(parts.starts_with(preview));
        // For these offsets the sixteenth entry crosses the metadata ceiling
        assert_eq!(preview.len(), 15);
        assert_eq!(
            joined.details.get("omitted_part_previews"),
            Some(&json!(count - preview.len()))
        );
        assert!(serde_json::to_vec(&joined.details)?.len() <= MAX_NODE_DETAILS_BYTES);
        let mut expected = Vec::new();
        for (index, (&id, part)) in selected.iter().zip(parts).enumerate() {
            let input = case.node(id).ok_or("input node")?;
            let bytes = retained(&case, input)?;
            assert_eq!(
                part,
                &json!({
                    "index":index, "input_node":id, "input_blob":input.blob,
                    "input_sha256":l2_workbench::sha256(bytes), "input_length":bytes.len(),
                    "output_offset":expected.len(), "output_length":bytes.len(),
                })
            );
            expected.extend_from_slice(bytes);
        }
        let edges = result.edges()?;
        let origins = edges
            .iter()
            .filter(|edge| edge.to == joined.id && edge.relation == "concatenated_into")
            .map(|edge| edge.from);
        assert!(origins.eq(selected.iter().copied()));
        assert_eq!(retained(&result, joined)?, expected);
        assert_eq!(
            record.get("output_sha256"),
            Some(&json!(l2_workbench::sha256(&expected)))
        );
    }
    Ok(())
}

#[test]
fn single_and_batched_joins_match() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let mut ids = Vec::new();
    for byte in 0..65_u8 {
        ids.push(case.add_bytes_node("part", &[byte], vec![], Value::Null)?);
    }
    let direct = join(&case, &ids)?;
    let mut groups = Vec::new();
    for group in ids.chunks(8) {
        case = join(&case, group)?;
        groups.push(object(&case)?.id);
    }
    let batched = join(&case, &groups)?;
    assert_eq!(object(&direct)?.blob, object(&batched)?.blob);
    assert_eq!(
        retained(&batched, object(&batched)?)?,
        (0..65_u8).collect::<Vec<_>>()
    );
    Ok(())
}
