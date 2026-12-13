use crate::evidence::{Case, EvidenceError, MAX_SOURCE_ALIASES, MAX_SOURCES};

fn digest(n: usize) -> String {
    format!("{n:064x}")
}

fn populated_case() -> Result<Case, EvidenceError> {
    let mut case = Case::new();
    for n in 0..MAX_SOURCES {
        let hash = digest(n + 1);
        case.add_source(&format!("source-{n}.pcap"), "file", 1, &hash, None)?;
        for alias in 0..32 {
            case.add_source(
                &format!("source-{n}-alias-{alias}.pcap"),
                "file",
                1,
                &hash,
                None,
            )?;
        }
    }
    Ok(case)
}

fn case_with_two_sources() -> Result<(Case, String, String), EvidenceError> {
    let mut case = Case::new();
    let (first, second) = (digest(10), digest(11));
    case.add_source("first.pcap", "file", 1, &first, None)?;
    case.add_source("second.pcap", "file", 1, &second, None)?;
    Ok((case, first, second))
}

#[test]
fn transaction_snapshots_changed_sources_lazily_and_restores_them() -> Result<(), EvidenceError> {
    let mut case = populated_case()?;
    let source_count = case.sources().len();
    case.transaction(|c| {
        assert!(
            c.transaction_checkpoints
                .last()
                .is_some_and(|cp| cp.source_snapshots.is_empty())
        );
        c.add_limitation("A bounded transaction without source changes")?;
        assert_eq!(*c, c.try_clone()?);
        assert_eq!(Case::from_json(&c.to_json()?)?, *c);
        Ok(())
    })?;
    assert_eq!(case.sources().len(), source_count);
    case.validate()?;

    let original = case
        .sources()
        .first()
        .ok_or(EvidenceError::MissingReference { kind: "source" })?
        .clone();
    let hash = digest(1);
    let result = case.transaction(|c| {
        for alias in 32..MAX_SOURCE_ALIASES {
            c.add_source(
                &format!("source-0-alias-{alias}.pcap"),
                "file",
                1,
                &hash,
                None,
            )?;
        }
        let cp = c
            .transaction_checkpoints
            .last()
            .ok_or(EvidenceError::HashMismatch)?;
        assert_eq!(cp.source_snapshots.len(), 1);
        assert_eq!(
            cp.source_snapshots.get(&0).map(|s| s.aliases.len()),
            Some(32)
        );
        Err::<(), _>(EvidenceError::InvalidSourceRange)
    });
    assert_eq!(result, Err(EvidenceError::InvalidSourceRange));
    assert_eq!(case.sources().first(), Some(&original));
    case.validate()
}

#[test]
fn nested_source_transactions_restore_aliases_and_indexes_at_each_level()
-> Result<(), EvidenceError> {
    let (mut case, first, second) = case_with_two_sources()?;
    let original = case.sources().to_vec();
    let outer = case.transaction(|c| {
        c.add_source("first-outer.pcap", "file", 1, &first, None)?;
        c.transaction(|c| {
            c.add_source("first-inner.pcap", "file", 1, &first, None)?;
            c.add_source("second-inner.pcap", "file", 1, &second, None)?;
            Ok(())
        })?;
        Err::<(), _>(EvidenceError::InvalidSourceRange)
    });
    assert_eq!(outer, Err(EvidenceError::InvalidSourceRange));
    assert_eq!(case.sources(), original);
    case.validate()?;

    case.transaction(|c| {
        c.add_source("first-outer.pcap", "file", 1, &first, None)?;
        let inner = c.transaction(|c| {
            c.add_source("first-inner.pcap", "file", 1, &first, None)?;
            c.add_source("second-inner.pcap", "file", 1, &second, None)?;
            Err::<(), _>(EvidenceError::InvalidSourceRange)
        });
        assert_eq!(inner, Err(EvidenceError::InvalidSourceRange));
        Ok(())
    })?;
    let first_src = case
        .sources()
        .first()
        .ok_or(EvidenceError::MissingReference { kind: "source" })?;
    let second_src = case
        .sources()
        .get(1)
        .ok_or(EvidenceError::MissingReference { kind: "source" })?;
    assert_eq!(first_src.aliases, ["first-outer.pcap"]);
    assert_eq!(second_src.aliases, [] as [&str; 0]);
    case.validate()?;

    let mut indexed = Case::new();
    let (base, outer_hash, inner_hash) = (digest(20), digest(21), digest(22));
    let (outer_id, inner_id) = (
        format!("sha256:{outer_hash}"),
        format!("sha256:{inner_hash}"),
    );
    indexed.add_source("first.pcap", "file", 1, &base, None)?;
    let outer_err = indexed.transaction(|c| {
        assert_eq!(
            c.add_source("outer.pcap", "file", 1, &outer_hash, None)?,
            outer_id
        );
        let inner = c.transaction(|c| {
            c.add_source("inner.pcap", "file", 1, &inner_hash, None)?;
            Err::<(), _>(EvidenceError::InvalidSourceRange)
        });
        assert_eq!(inner, Err(EvidenceError::InvalidSourceRange));
        assert_eq!(c.sources().len(), 2);
        assert_eq!(c.source_index.get(&outer_id), Some(&1));
        assert!(!c.source_index.contains_key(&inner_id));
        c.validate()?;
        Err::<(), _>(EvidenceError::InvalidSourceRange)
    });
    assert_eq!(outer_err, Err(EvidenceError::InvalidSourceRange));
    assert_eq!(indexed.sources().len(), 1);
    assert!(!indexed.source_index.contains_key(&outer_id));
    assert!(!indexed.source_index.contains_key(&inner_id));
    indexed.validate()?;

    assert_eq!(
        indexed.add_source("outer.pcap", "file", 1, &outer_hash, None)?,
        outer_id
    );
    let inner_id = indexed.add_source("inner.pcap", "file", 1, &inner_hash, None)?;
    assert_eq!(indexed.source_index.get(&outer_id), Some(&1));
    assert_eq!(indexed.source_index.get(&inner_id), Some(&2));
    indexed.validate()
}

#[test]
fn rollback_restores_source_blob_attachment_and_panic_unwind_clears_scope()
-> Result<(), EvidenceError> {
    let mut case = Case::new();
    let bytes = b"source retained during the failed transaction";
    let hash = crate::sha256(bytes);
    let len = u64::try_from(bytes.len()).map_err(|_| EvidenceError::InvalidSourceRange)?;
    case.add_source("source.pcap", "file", len, &hash, None)?;
    let result = case.transaction(|c| {
        let blob = c.add_blob(bytes)?;
        c.add_source("source.pcap", "file", len, &hash, Some(&blob))?;
        assert_eq!(
            c.transaction_checkpoints
                .last()
                .map(|cp| cp.source_snapshots.len()),
            Some(1)
        );
        Err::<(), _>(EvidenceError::InvalidSourceRange)
    });
    assert_eq!(result, Err(EvidenceError::InvalidSourceRange));
    assert!(case.sources().first().is_some_and(|s| s.blob.is_none()));
    assert_eq!(case.blobs(), []);
    case.validate()?;

    let mut unwind_case = Case::new();
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _: Result<(), EvidenceError> = unwind_case.transaction(|c| {
            c.add_limitation("Retained partial change")?;
            std::panic::resume_unwind(Box::new(()))
        });
    }));
    assert!(unwind.is_err());
    assert!(unwind_case.transaction_checkpoints.is_empty());
    assert_eq!(unwind_case.limitations(), ["Retained partial change"]);
    Ok(())
}
