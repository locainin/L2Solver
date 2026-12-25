use super::support::{hypothesis, open_db, reverse_recipe};
use crate::support::TestResult;
use l2_workbench::{
    derivation::{Operation, Recipe},
    evidence::Case,
    journal::{
        Check, CheckKind, CheckOutcome, DerivationInput, Hypothesis, Journal, JournalOptions,
    },
};
use serde_json::json;
use std::path::Path;

fn sample_journal(path: &Path) -> TestResult<(Journal, u64)> {
    let mut case = Case::new();
    let node = case.add_bytes_node("sample", b"abc", Vec::new(), json!({}))?;
    Ok((
        Journal::create(path, &case, JournalOptions::default())?,
        node,
    ))
}

#[test]
fn hypotheses_deduplicate_reported_rejections_reopen() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut journal = Journal::create(dir.path(), &Case::new(), JournalOptions::default())?;
    let model = Hypothesis {
        title: "A selected decoding model".into(),
        input: json!({"source":"sample","offset":4}),
        operation: json!({"kind":"reverse"}),
        assumptions: vec!["Boundary is supplied".into()],
    };
    let id = journal.record(&model)?;
    assert_eq!(id, journal.record(&model)?);
    journal.record_check(
        &id,
        &Check {
            kind: CheckKind::ReportedExternal,
            outcome: CheckOutcome::Fail,
            explanation: "Exact candidate was reported rejected".into(),
        },
        b"Original response supplied by analyst",
    )?;
    drop(journal);
    let journal = Journal::open(dir.path(), JournalOptions::default())?;
    let entry = journal.entry(&id)?;
    assert_eq!(entry.checks.len(), 1);
    assert_eq!(
        entry.checks.first().ok_or("missing check")?.check.outcome,
        CheckOutcome::Fail
    );
    assert_eq!(entry.conclusion, "falsified_under_recorded_checks");
    assert_eq!(journal.overview()?.hypotheses, 1);
    Ok(())
}

#[test]
fn derivations_store_without_base_case() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (mut journal, node) = sample_journal(dir.path())?;
    let before = std::fs::read(dir.path().join("base-case.json"))?;
    let id = journal.derive(DerivationInput::BaseNode(node), &reverse_recipe())?;
    let entry = journal.entry(&id)?;
    assert_eq!(journal.output(&id)?, b"cba");
    assert_eq!(entry.conclusion, "unresolved");
    assert_eq!(std::fs::read(dir.path().join("base-case.json"))?, before);
    Ok(())
}

#[test]
fn missing_hypotheses_base_evidence_rejected() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut journal = Journal::create(dir.path(), &Case::new(), JournalOptions::default())?;
    assert!(
        journal
            .record_check(
                "missing",
                &Check {
                    kind: CheckKind::Structural,
                    outcome: CheckOutcome::Pass,
                    explanation: "check".into()
                },
                b"evidence"
            )
            .is_err()
    );
    std::fs::write(dir.path().join("base-case.json"), b"{}")?;
    assert!(journal.base_case().is_err());
    Ok(())
}

#[test]
fn verification_changed_metadata_budgets_insertion() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut journal = Journal::create(
        dir.path(),
        &Case::new(),
        JournalOptions {
            cache_mib: 1,
            max_entry_bytes: 128,
            ..JournalOptions::default()
        },
    )?;
    assert!(journal.record(&hypothesis(&"x".repeat(256))).is_err());
    assert_eq!(journal.overview()?.hypotheses, 0);
    let id = journal.record(&hypothesis("model"))?;
    journal.record_check(
        &id,
        &Check {
            kind: CheckKind::Structural,
            outcome: CheckOutcome::Pass,
            explanation: "input is valid".into(),
        },
        b"original",
    )?;
    journal.verify()?;
    open_db(dir.path())?.execute("UPDATE objects SET bytes=?1", [b"changed".as_slice()])?;
    assert!(journal.verify().is_err());
    Ok(())
}

#[test]
fn journal_verification_receipt_linked_output() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (mut journal, node) = sample_journal(dir.path())?;
    let id = journal.derive(DerivationInput::BaseNode(node), &reverse_recipe())?;
    journal.verify()?;
    let db = open_db(dir.path())?;
    let digest = l2_workbench::sha256(b"other output");
    db.execute(
        "INSERT INTO objects VALUES(?1,?2)",
        rusqlite::params![digest, b"other output".as_slice()],
    )?;
    db.execute(
        "UPDATE hypotheses SET output=?1 WHERE id=?2",
        rusqlite::params![digest, id],
    )?;
    assert!(journal.verify().is_err());
    Ok(())
}

#[test]
fn long_histories_without_omitted_failure() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut journal = Journal::create(
        dir.path(),
        &Case::new(),
        JournalOptions {
            cache_mib: 1,
            max_entry_bytes: 512,
            ..JournalOptions::default()
        },
    )?;
    let id = journal.record(&hypothesis("model"))?;
    for index in 0..12 {
        journal.record_check(
            &id,
            &Check {
                kind: CheckKind::Structural,
                outcome: if index == 11 {
                    CheckOutcome::Fail
                } else {
                    CheckOutcome::Pass
                },
                explanation: format!("condition {index}"),
            },
            b"evidence",
        )?;
    }
    let preview = journal.entry(&id)?;
    assert!(preview.checks_omitted > 0);
    assert_eq!(preview.conclusion, "falsified_under_recorded_checks");
    let (mut cursor, mut seen) = (0, 0);
    loop {
        let mut added = 0;
        journal.visit_checks(&id, cursor, Some(3), |check| {
            cursor = check.id;
            seen += 1;
            added += 1;
            Ok(())
        })?;
        if added == 0 {
            break;
        }
    }
    assert_eq!(seen, 12);
    journal.verify()?;
    Ok(())
}

#[test]
fn derived_outputs_failed_parents_rejected() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (mut journal, node) = sample_journal(dir.path())?;
    let reverse = reverse_recipe();
    let parent = journal.derive(DerivationInput::BaseNode(node), &reverse)?;
    let child = journal.derive(DerivationInput::DerivedOutput(&parent), &reverse)?;
    assert_eq!(journal.output(&child)?, b"abc");
    assert_eq!(
        journal
            .entry(&child)?
            .hypothesis
            .input
            .get("parent")
            .ok_or("missing parent reference")?
            .as_str(),
        Some(parent.as_str())
    );
    let failed = journal.derive(
        DerivationInput::BaseNode(node),
        &Recipe {
            steps: vec![Operation::Slice {
                start: 10,
                length: Some(2),
            }],
            constraints: Vec::new(),
        },
    )?;
    assert!(
        journal
            .derive(DerivationInput::DerivedOutput(&failed), &reverse)
            .is_err()
    );
    journal.verify()?;
    Ok(())
}

#[test]
fn entry_and_review_enforce_current_reader_budget() -> TestResult {
    // Oversized model exceeds reader budget on reopen
    let dir = tempfile::tempdir()?;
    let mut writer = Journal::create(dir.path(), &Case::new(), JournalOptions::default())?;
    let id = writer.record(&hypothesis(&"large".repeat(200)))?;
    drop(writer);
    let reader = Journal::open(
        dir.path(),
        JournalOptions {
            cache_mib: 1,
            max_entry_bytes: 128,
            ..JournalOptions::default()
        },
    )?;
    assert!(reader.entry(&id).is_err());

    // Oversized check exceeds reader budget before evaluating malformed JSON
    let dir2 = tempfile::tempdir()?;
    let mut writer = Journal::create(dir2.path(), &Case::new(), JournalOptions::default())?;
    let id = writer.record(&hypothesis("model"))?;
    writer.record_check(
        &id,
        &Check {
            kind: CheckKind::Independent,
            outcome: CheckOutcome::Pass,
            explanation: "evidence ".repeat(100),
        },
        b"support",
    )?;
    drop(writer);
    let reader = Journal::open(
        dir2.path(),
        JournalOptions {
            cache_mib: 1,
            max_entry_bytes: 256,
            ..JournalOptions::default()
        },
    )?;
    assert!(reader.entry(&id).is_err());
    assert!(reader.visit_review(None, |_| Ok(())).is_err());
    open_db(dir2.path())?.execute("UPDATE checks SET value=?1", ["malformed".repeat(100)])?;
    let error = reader
        .entry(&id)
        .err()
        .ok_or("expected oversized metadata error")?;
    assert!(
        error
            .to_string()
            .contains("configured metadata reader budget")
    );
    Ok(())
}

#[test]
fn derivation_receipts_inside_shared_snapshot() -> TestResult {
    let directory = tempfile::tempdir()?;
    let (mut journal, node) = sample_journal(directory.path())?;
    let id = journal.derive(DerivationInput::BaseNode(node), &reverse_recipe())?;
    journal.record_check(
        &id,
        &Check {
            kind: CheckKind::Independent,
            outcome: CheckOutcome::Pass,
            explanation: "reviewed retained output".into(),
        },
        b"review evidence",
    )?;
    let mut visited = 0;
    journal.visit_review(None, |entry| {
        assert!(entry.derivation.is_some());
        let recorded = entry.checks.first().ok_or("missing recorded check")?;
        assert_eq!(recorded.identity.len(), 64);
        visited += 1;
        Ok(())
    })?;
    assert_eq!(visited, 1);
    journal.verify()?;
    Ok(())
}

#[derive(Clone, Copy)]
enum TamperKind {
    Evidence,
    Model,
}

#[test]
fn entry_entries_and_review_reject_tampered_evidence_and_model_before_visiting() -> TestResult {
    for tamper in [TamperKind::Evidence, TamperKind::Model] {
        let directory = tempfile::tempdir()?;
        let mut journal =
            Journal::create(directory.path(), &Case::new(), JournalOptions::default())?;
        let id = journal.record(&hypothesis("Candidate"))?;
        journal.record_check(
            &id,
            &Check {
                kind: CheckKind::Independent,
                outcome: CheckOutcome::Pass,
                explanation: "supporting bytes were checked".into(),
            },
            b"original supporting evidence",
        )?;
        let evidence_hash = journal
            .entry(&id)?
            .checks
            .first()
            .ok_or("missing supporting check")?
            .evidence_sha256
            .clone();
        let db = open_db(directory.path())?;
        match tamper {
            TamperKind::Evidence => {
                db.execute(
                    "UPDATE objects SET bytes=?1 WHERE sha256=?2",
                    rusqlite::params![b"changed supporting evidence".as_slice(), evidence_hash],
                )?;
            }
            TamperKind::Model => {
                let mut changed = hypothesis("Candidate");
                changed.operation = json!({"kind":"different operation"});
                db.execute(
                    "UPDATE hypotheses SET model=?1 WHERE id=?2",
                    rusqlite::params![serde_json::to_string(&changed)?, id],
                )?;
            }
        }

        assert!(journal.entry(&id).is_err());

        let mut visited = false;
        assert!(
            journal
                .visit_entries(None, None, |_| {
                    visited = true;
                    Ok(())
                })
                .is_err()
        );
        assert!(!visited, "entries must verify before invoking the visitor");

        assert!(
            journal
                .visit_review(None, |_| {
                    visited = true;
                    Ok(())
                })
                .is_err()
        );
        assert!(!visited, "review must validate before emitting entries");
    }
    Ok(())
}
