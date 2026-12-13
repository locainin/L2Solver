use super::{RelationalReplayHistory, TestResult, checkpoint_history};
use serde_json::{Value, json};

#[test]
fn history_checkpoint_validates_limits_markers_published_rules_and_legacy_versions()
-> TestResult<()> {
    let (history, published) = checkpoint_history()?;
    let original = serde_json::to_value(&history)?;
    let entries = original
        .get("entries")
        .and_then(Value::as_array)
        .ok_or("missing entries")?;
    assert!(
        entries
            .iter()
            .any(|e| e.get(1).is_some_and(|v| v == "Rejected")),
        "fixture must include a saved rejection"
    );

    // 1. Rejections require valid replay limits
    for limits in [json!(null), json!([0, 1024]), json!([32, 0])] {
        let mut changed = original.clone();
        *changed.get_mut("limits").ok_or("missing limits")? = limits.clone();
        assert!(
            serde_json::from_value::<RelationalReplayHistory>(changed).is_err(),
            "accepted a rejection with invalid limits {limits}"
        );
    }

    // 2. Marker byte accounting must match the saved history
    let mut bad_markers = original.clone();
    let marker_bytes = bad_markers
        .get_mut("marker_bytes")
        .ok_or("missing marker storage")?;
    *marker_bytes = json!(marker_bytes.as_u64().ok_or("invalid marker storage")? + 1);
    assert!(serde_json::from_value::<RelationalReplayHistory>(bad_markers).is_err());

    // 3. Prior checkpoint versions (1 and 2) remain readable
    for version in [1, 2] {
        let mut older = original.clone();
        let fields = older.as_object_mut().ok_or("invalid checkpoint")?;
        fields.remove("marker_bytes");
        if version == 1 {
            fields.remove("sorted_len");
        }
        fields.insert("version".to_owned(), json!(version));
        let restored: RelationalReplayHistory = serde_json::from_value(older)?;
        assert_eq!(
            (restored.storage_bytes(), restored.is_complete()),
            (history.storage_bytes(), history.is_complete())
        );
    }

    // 4. Published rules registered before any search round-trip cleanly
    let mut pre = RelationalReplayHistory::new(1024 * 1024);
    assert!(pre.register_published_rule(&published));
    let restored: RelationalReplayHistory = serde_json::from_slice(&serde_json::to_vec(&pre)?)?;
    assert!(restored.is_complete() && restored.storage_bytes() == pre.storage_bytes());
    Ok(())
}
