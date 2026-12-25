use super::range;
use l2_workbench::{
    evidence::{Case, CaseResourceUsage, EvidenceError},
    sha256,
};
use serde_json::json;

const fn usage(blob_bytes: usize, details_bytes: usize, source_ranges: usize) -> CaseResourceUsage {
    CaseResourceUsage {
        blob_bytes,
        details_bytes,
        source_ranges,
    }
}

#[test]
fn resource_usage_tracks_unique_blobs_details_ranges_and_repeated_reads()
-> Result<(), EvidenceError> {
    let mut case = Case::new();
    assert_eq!(case.resource_usage(), usage(0, 0, 0));

    let source_bytes = b"payload";
    let blob = case.add_blob(source_bytes)?;
    assert_eq!(case.add_blob(source_bytes)?, blob);
    let other_blob = case.add_blob(b"other")?;
    let source = case.add_source(
        "sample.bin",
        "file",
        source_bytes.len() as u64,
        &sha256(source_bytes),
        Some(&blob),
    )?;
    case.add_node(
        "sample",
        Some(&blob),
        vec![range(&source, None, 0, 1), range(&source, None, 1, 2)],
        json!({"a": 1}),
    )?;
    case.add_node("other", Some(&other_blob), Vec::new(), json!({"b": 2}))?;

    let expected = usage(source_bytes.len() + b"other".len(), 14, 2);
    let before = case.try_clone()?;
    for _ in 0..32 {
        assert_eq!(case.resource_usage(), expected);
    }
    assert_eq!(case, before);
    case.validate()
}

#[test]
fn resource_usage_tracks_commits_and_restores_failed_nested_transactions()
-> Result<(), EvidenceError> {
    let mut case = Case::new();
    case.add_bytes_node("base", b"base", Vec::new(), json!({"a": 1}))?;
    assert_eq!(case.resource_usage(), usage(4, 7, 0));

    case.transaction(|case| {
        case.add_bytes_node("committed", b"add", Vec::new(), json!({"b": 2}))?;
        Ok::<_, EvidenceError>(())
    })?;
    let committed = usage(7, 14, 0);
    assert_eq!(case.resource_usage(), committed);

    let rolled_back = case.transaction(|case| {
        case.add_bytes_node("outer", b"outer", Vec::new(), json!({"c": 3}))?;
        case.transaction(|case| {
            case.add_bytes_node("inner", b"inner", Vec::new(), json!({"d": 4}))?;
            Ok::<_, EvidenceError>(())
        })?;
        Err::<(), _>(EvidenceError::InvalidSourceRange)
    });
    assert_eq!(rolled_back, Err(EvidenceError::InvalidSourceRange));
    assert_eq!(case.resource_usage(), committed);

    case.transaction(|case| {
        case.add_bytes_node("outer", b"outer", Vec::new(), json!({"c": 3}))?;
        let inner = case.transaction(|case| {
            case.add_bytes_node("inner", b"inner", Vec::new(), json!({"d": 4}))?;
            Err::<(), _>(EvidenceError::InvalidSourceRange)
        });
        assert_eq!(inner, Err(EvidenceError::InvalidSourceRange));
        Ok::<_, EvidenceError>(())
    })?;
    assert_eq!(case.resource_usage(), usage(7 + b"outer".len(), 21, 0));
    case.validate()
}
