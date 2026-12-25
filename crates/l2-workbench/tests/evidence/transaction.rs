use super::{bytes_node, edge, range};
use l2_workbench::{
    evidence::{
        Case, EvidenceError,
        EvidenceStatus::{Hypothesis, Observed},
    },
    sha256,
};
use serde_json::json;

#[test]
fn transaction_commits_and_rolls_back_case_and_dedup_changes() -> Result<(), EvidenceError> {
    let mut committed = Case::with_blob_limit(64)?;
    let ids = committed.transaction(|c| {
        let raw = b"captured source";
        let blob = c.add_blob(raw)?;
        let src = c.add_source("capture.bin", "file", 15, &sha256(raw), Some(&blob))?;
        let first = c.add_node(
            "observation",
            Some(&blob),
            vec![range(&src, None, 0, 4)],
            json!({"part": "first"}),
        )?;
        let second = bytes_node(c, "derived", b"derived", json!({}))?;
        c.add_edge(edge(
            second,
            first,
            "derived_from",
            Observed,
            "derived from the retained source",
        ))?;
        c.mark_incomplete("The transaction records a bounded sample")?;
        Ok((first, second))
    })?;
    assert_eq!(ids, (1, 2));
    assert_eq!(
        (
            committed.sources().len(),
            committed.blobs().len(),
            committed.nodes().len(),
            committed.edges().len()
        ),
        (1, 2, 2, 1)
    );
    assert_eq!(
        committed.limitations(),
        &["The transaction records a bounded sample"]
    );
    assert!(!committed.collection_complete() && committed.blob_byte_limit() == Some(64));
    committed.validate()?;

    let mut case = Case::with_blob_limit(64)?;
    let orig_bytes = b"original";
    let orig_blob = case.add_blob(orig_bytes)?;
    let orig_src = case.add_source("original.bin", "file", 8, &sha256(orig_bytes), None)?;
    let orig_node = case.add_node(
        "original",
        Some(&orig_blob),
        vec![range(&orig_src, None, 0, 2)],
        json!({"existing": true}),
    )?;
    let before = case.try_clone()?;
    let res = case.transaction(|c| {
        bytes_node(c, "new", b"new blob", json!({"count": 2}))?;
        c.add_source(
            "alternate.bin",
            "file",
            8,
            &sha256(orig_bytes),
            Some(&orig_blob),
        )?;
        c.add_source("new-source.bin", "file", 1, &"a".repeat(64), None)?;
        c.add_edge(edge(
            orig_node,
            2,
            "supports",
            Hypothesis,
            "a later observation supports the original",
        ))?;
        c.mark_incomplete("A later collection step was omitted")?;
        Err::<(), _>(EvidenceError::InvalidSourceRange)
    });
    assert_eq!(res, Err(EvidenceError::InvalidSourceRange));
    assert_eq!((&case, case.blob_byte_limit()), (&before, Some(64)));
    assert!(
        case.sources()
            .first()
            .is_some_and(|s| s.aliases.is_empty() && s.blob.is_none())
    );
    case.validate()
}

#[test]
fn failed_transaction_releases_dedup_blob_entry() -> Result<(), EvidenceError> {
    let mut dedup = Case::new();
    let retry = b"retry blob";
    let expected = format!("sha256:{}", sha256(retry));
    let failed = dedup.transaction(|c| {
        assert_eq!(c.add_blob(retry)?, expected);
        Err::<(), _>(EvidenceError::InvalidSourceRange)
    });
    assert_eq!(failed, Err(EvidenceError::InvalidSourceRange));
    assert_eq!(dedup.blobs(), []);
    assert_eq!(dedup.add_blob(retry)?, expected);
    bytes_node(&mut dedup, "retry", retry, json!({}))?;
    dedup.validate()
}

#[test]
fn nested_transactions_follow_results() -> Result<(), EvidenceError> {
    let mut case = Case::new();
    let res = case.transaction(|c| {
        c.add_limitation("outer change")?;
        c.transaction(|c| c.add_limitation("inner committed change"))?;
        Err::<(), _>(EvidenceError::InvalidSourceRange)
    });
    assert_eq!(res, Err(EvidenceError::InvalidSourceRange));
    assert!(case.limitations().is_empty() && case.collection_complete());

    case.transaction(|c| {
        c.add_limitation("outer committed change")?;
        let inner = c.transaction(|c| {
            c.mark_incomplete("inner rollback")?;
            Err::<(), _>(EvidenceError::InvalidSourceRange)
        });
        assert_eq!(inner, Err(EvidenceError::InvalidSourceRange));
        Ok(())
    })?;
    assert_eq!(case.limitations(), &["outer committed change"]);
    assert!(case.collection_complete());
    case.validate()
}
