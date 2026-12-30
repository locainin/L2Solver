//! Damage to the private scratch file must never pass through to a checkpoint

use super::*;
use serde_json::{Value, json};

#[test]
fn truncated_payload_rejects_live_read_clone_and_checkpoint()
-> Result<(), Box<dyn std::error::Error>> {
    let mut case = Case::new();
    case.enable_paged_relationships();
    let data = (0..4096_u64)
        .map(|n| crate::sha256(&n.to_le_bytes()))
        .collect::<String>();
    let bytes = serde_json::to_vec(&data)?;
    let node = case.add_export_receipt_node(
        "record_parse_receipt",
        &bytes,
        json!({"representation":"json_blob"}),
    )?;
    let file = case
        .payloads
        .file
        .as_mut()
        .ok_or("missing payloads")?
        .get_mut()
        .map_err(|_| "poisoned file")?;
    file.set_len(8)?;
    assert!(case.read_export_receipt::<Value>(node).is_err());
    assert!(case.validate().is_err());
    assert!(case.try_clone().is_err());
    let mut result = Vec::new();
    assert!(
        crate::evidence::write_published_case(&case, &json!({}), 1, &mut result, None).is_err()
    );
    assert_eq!(result.len(), 0);
    let temp = tempfile::tempdir()?;
    let mut graph = crate::evidence::DiskGraph::create(&temp.path().join("graph"))?;
    assert!(graph.transaction(|batch| batch.append_case(&case)).is_err());
    assert_eq!(graph.metadata()?.blobs, 0);
    Ok(())
}
