use super::*;

#[test]
fn duplicate_blob_skips_memory_clone_before_dedup() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let payload = vec![0x42_u8; 4096];
    let first = case.add_bytes_node("candidate", &payload, Vec::new(), json!({}))?;
    let second = case.add_bytes_node("candidate", &payload, Vec::new(), json!({}))?;
    let blob_id = case
        .node(first)
        .and_then(|node| node.blob.clone())
        .ok_or("missing blob")?;
    // A 1-byte budget rejects any clone, proving parsed_blobs short-circuits first
    let tight = MemoryBudget::new(1);
    let limits = ExpansionLimits {
        depth: 1,
        objects: 8,
        input_bytes: 8192,
        archive_entries: 4,
        member_bytes: 4096,
        zip_work_bytes: 4096,
        retained_bytes: 8192,
    };
    let mut service = ExpansionService::new(&mut case, limits, Some(&tight));
    service.parsed_blobs.insert(blob_id, first);
    let result = service.input_for_item(WorkItem {
        node: second,
        depth: 0,
        root: false,
    })?;
    assert!(result.is_none());
    assert!(case.has_edge(second, first, "same_bytes_as", EvidenceStatus::Observed)?);
    Ok(())
}
