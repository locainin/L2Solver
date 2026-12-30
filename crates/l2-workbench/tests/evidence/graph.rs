use super::{TestResult, edge, range};
use l2_workbench::{
    evidence::{
        Case,
        EvidenceStatus::{Hypothesis, Unresolved},
        MAX_SOURCE_ALIASES,
    },
    sha256,
};
use serde_json::json;

#[test]
fn content_hashes_deduplicate_blobs_and_track_source_aliases() -> TestResult {
    let mut case = Case::new();
    let bytes = b"generic evidence";
    let blob = case.add_blob(bytes)?;
    assert_eq!(case.add_blob(bytes)?, blob);
    let (len, hash) = (u64::try_from(bytes.len())?, sha256(bytes));
    let first = case.add_source("first.bin", "file", len, &hash, Some(&blob))?;
    assert_eq!(
        case.add_source("copy.bin", "file", len, &hash, Some(&blob))?,
        first
    );
    assert_eq!((case.blobs().len(), case.sources().len()), (1, 1));
    let stored = case.sources().first().ok_or("source was not stored")?;
    assert_eq!(
        (stored.label.as_str(), stored.aliases.as_slice()),
        ("first.bin", &["copy.bin".to_owned()][..])
    );
    Ok(())
}

#[test]
fn invalid_ranges_endpoints_labels_and_alias_limits_are_enforced() -> TestResult {
    let mut case = Case::new();
    let bytes = b"abc";
    let blob = case.add_blob(bytes)?;
    assert!(
        case.add_source("nested/path.bin", "file", 3, &sha256(bytes), None)
            .is_err()
    );
    let source = case.add_source("sample.bin", "file", 3, &sha256(bytes), Some(&blob))?;

    assert!(
        case.add_node(
            "literal",
            None,
            vec![range(&source, Some(1), 2, 2)],
            json!({})
        )
        .is_err()
    );
    assert!(
        case.add_node("literal", Some("sha256:unknown"), Vec::new(), json!({}))
            .is_err()
    );
    assert_eq!(case.nodes(), []);

    let id = case.add_node(
        "literal",
        Some(&blob),
        vec![range(&source, None, 0, 1)],
        json!({ "role": "observed literal" }),
    )?;
    assert!(
        case.add_edge(edge(
            id,
            id + 1,
            "supports",
            Hypothesis,
            "unavailable endpoint"
        ))
        .is_err()
    );
    assert!(case.edges()?.is_empty());
    case.add_edge(edge(
        id,
        id,
        "same_value",
        Unresolved,
        "value equality does not establish ownership",
    ))?;
    case.validate()?;

    let mut aliases = Case::new();
    let raw = b"same bytes";
    let digest = sha256(raw);
    let primary = aliases.add_source("primary.bin", "file", 10, &digest, None)?;
    for i in 0..MAX_SOURCE_ALIASES {
        aliases.add_source(&format!("alias-{i}.bin"), "file", 10, &digest, None)?;
    }
    let attached = aliases.add_blob(raw)?;
    let count = aliases
        .sources()
        .first()
        .map(|s| s.aliases.len())
        .ok_or("missing source")?;
    assert!(
        aliases
            .add_source("overflow.bin", "file", 10, &digest, Some(&attached))
            .is_err()
    );
    let stored = aliases.sources().first().ok_or("missing source")?;
    assert_eq!(
        (stored.id.as_str(), stored.aliases.len()),
        (primary.as_str(), count)
    );
    assert!(stored.blob.is_none());
    Ok(())
}
