use super::support::{assert_error_contains, event, hypothesis, open_db, reverse_recipe};
use crate::support::TestResult;
use l2_workbench::{
    evidence::Case,
    journal::{
        ChainDeadline, ChainPlan, Check, CheckKind, CheckOutcome, DerivationInput, EventSelector,
        Journal, JournalOptions,
    },
};
use serde_json::json;
use sha2::{Digest, Sha256};

const READER_BUDGET: usize = 256;
const OVERSIZED_COLUMN_BYTES: usize = 65_536;
const STREAMED_EVIDENCE_BYTES: usize = 128 * 1024 + 17;

fn budgeted_journal(path: &std::path::Path, max_entry_bytes: usize) -> TestResult<Journal> {
    Journal::create(
        path,
        &Case::new(),
        JournalOptions {
            cache_mib: 1,
            max_entry_bytes,
            ..JournalOptions::default()
        },
    )
}

fn default_hypothesis() -> l2_workbench::journal::Hypothesis {
    hypothesis("A retained model")
}

#[test]
fn exact_metadata_and_fixed_base_case_budgets() -> TestResult {
    let directory = tempfile::tempdir()?;
    let model = default_hypothesis();
    let encoded_length = serde_json::to_vec(&model)?.len();
    let mut writer = Journal::create(directory.path(), &Case::new(), JournalOptions::default())?;
    let id = writer.record(&model)?;
    drop(writer);
    for maximum in [encoded_length, encoded_length - 1] {
        let reader = Journal::open(
            directory.path(),
            JournalOptions {
                max_entry_bytes: maximum,
                ..JournalOptions::default()
            },
        )?;
        if maximum == encoded_length {
            assert_eq!(reader.entry(&id)?.hypothesis.title, model.title);
        } else {
            assert_error_contains(reader.entry(&id), "configured metadata reader budget")?;
        }
    }

    // Fixed base-case digest stays readable even under a 63-byte entry budget
    let tiny_dir = tempfile::tempdir()?;
    let tiny = budgeted_journal(tiny_dir.path(), 63)?;
    let expected = l2_workbench::sha256(&Case::new().to_json()?);
    assert_eq!(tiny.overview()?.base_case_sha256, expected);
    assert_eq!(tiny.base_case()?.to_json()?, Case::new().to_json()?);
    Ok(())
}

#[test]
fn derivation_references_oversized_hashes_loading() -> TestResult {
    for column in ["output", "receipt"] {
        let directory = tempfile::tempdir()?;
        let mut case = Case::new();
        let node = case.add_bytes_node("sample", b"abc", Vec::new(), json!({}))?;
        let mut journal = Journal::create(
            directory.path(),
            &case,
            JournalOptions {
                cache_mib: 1,
                max_entry_bytes: 1024,
                ..JournalOptions::default()
            },
        )?;
        let recipe = reverse_recipe();
        let id = journal.derive(DerivationInput::BaseNode(node), &recipe)?;
        let connection = open_db(directory.path())?;
        // Permit this fixture to contain the invalid reference checked by the reader
        connection.pragma_update(None, "foreign_keys", false)?;
        connection.execute(
            &format!("UPDATE hypotheses SET {column}=?1 WHERE id=?2"),
            rusqlite::params!["x".repeat(OVERSIZED_COLUMN_BYTES), id],
        )?;

        let expected = format!("journal derivation {column} must be a 64-character SHA-256 hash");
        assert_error_contains(journal.entry(&id), &expected)?;
        if column == "output" {
            assert_error_contains(
                journal.derive(DerivationInput::BaseNode(node), &recipe),
                &expected,
            )?;
        }
    }
    Ok(())
}

type VerifyTamper = fn(&mut Journal, &rusqlite::Connection) -> TestResult;

fn assert_verify_tamper_cases(cases: &[(&str, VerifyTamper, &str)]) -> TestResult {
    for &(label, tamper, expected) in cases {
        let dir = tempfile::tempdir()?;
        let mut journal = budgeted_journal(dir.path(), READER_BUDGET)?;
        let db = open_db(dir.path())?;
        tamper(&mut journal, &db)?;
        assert_error_contains(journal.verify(), expected)
            .map_err(|err| format!("{label}: {err}"))?;
    }
    Ok(())
}

#[test]
fn verify_rejects_tampered_metadata_and_event_columns() -> TestResult {
    assert_verify_tamper_cases(&[
        (
            "oversized model",
            |j, db| {
                let id = j.record(&default_hypothesis())?;
                let mut changed = default_hypothesis();
                changed.title = "x".repeat(READER_BUDGET * 4);
                db.execute(
                    "UPDATE hypotheses SET model=?1 WHERE id=?2",
                    rusqlite::params![serde_json::to_string(&changed)?, id],
                )?;
                Ok(())
            },
            "hypothesis exceeds configured metadata reader budget",
        ),
        (
            "empty hypothesis title",
            |j, db| {
                let id = j.record(&default_hypothesis())?;
                let mut changed = default_hypothesis();
                changed.title.clear();
                db.execute(
                    "UPDATE hypotheses SET model=?1 WHERE id=?2",
                    rusqlite::params![serde_json::to_string(&changed)?, id],
                )?;
                Ok(())
            },
            "hypothesis needs a title",
        ),
        (
            "oversized event JSON",
            |j, db| {
                j.record_event(&event(1, "observation", "lan", "host"))?;
                let mut changed = event(1, "observation", "lan", "host");
                changed.fields = json!({"payload":"x".repeat(READER_BUDGET * 4)});
                db.execute(
                    "UPDATE events SET value=?1",
                    [serde_json::to_string(&changed)?],
                )?;
                Ok(())
            },
            "event exceeds configured metadata reader budget",
        ),
        (
            "oversized event index column",
            |j, db| {
                j.record_event(&event(1, "observation", "lan", "host"))?;
                db.execute("UPDATE events SET kind=?1", ["x".repeat(READER_BUDGET * 4)])?;
                Ok(())
            },
            "event index column kind exceeds configured metadata reader budget",
        ),
        (
            "mismatched event index column",
            |j, db| {
                j.record_event(&event(1, "observation", "lan", "host"))?;
                db.execute("UPDATE events SET packet=2", [])?;
                assert_error_contains(
                    j.visit_events(0, None, |_| Ok(())),
                    "journal event index columns disagree with its evidence",
                )?;
                Ok(())
            },
            "journal event index columns disagree with its evidence",
        ),
    ])
}

#[test]
fn verify_rejects_tampered_identities_and_missing_event_source() -> TestResult {
    assert_verify_tamper_cases(&[
        (
            "non-hash event identity",
            |j, db| {
                j.record_event(&event(1, "observation", "lan", "host"))?;
                db.execute("UPDATE events SET identity=?1", ["x".repeat(4096)])?;
                Ok(())
            },
            "journal event identity must be a 64-character SHA-256 hash",
        ),
        (
            "non-hash hypothesis identity",
            |j, db| {
                j.record(&default_hypothesis())?;
                db.execute("UPDATE hypotheses SET id=?1", ["x".repeat(4096)])?;
                Ok(())
            },
            "journal hypothesis identity must be a 64-character SHA-256 hash",
        ),
        (
            "non-hash object identity",
            |_, db| {
                db.execute(
                    "INSERT INTO objects(sha256,bytes) VALUES(?1,?2)",
                    rusqlite::params!["x".repeat(4096), b"evidence".as_slice()],
                )?;
                Ok(())
            },
            "journal object identity must be a 64-character SHA-256 hash",
        ),
        (
            "empty required event source",
            |j, db| {
                let mut changed = event(1, "observation", "lan", "host");
                j.record_event(&changed)?;
                changed.source.clear();
                let value = serde_json::to_string(&changed)?;
                let identity = l2_core::hex::encode_hex(&Sha256::digest(value.as_bytes()));
                db.execute(
                    "UPDATE events SET identity=?1,source=?2,value=?3",
                    rusqlite::params![identity, changed.source, value],
                )?;
                Ok(())
            },
            "events need source, scope, kind and one-based packet order",
        ),
    ])
}

#[test]
fn base_case_rejects_oversized_and_invalid_digest_metadata() -> TestResult {
    for bad_value in ["x".repeat(OVERSIZED_COLUMN_BYTES), "invalid".to_owned()] {
        let dir = tempfile::tempdir()?;
        let journal = budgeted_journal(dir.path(), READER_BUDGET)?;
        open_db(dir.path())?.execute(
            "UPDATE metadata SET value=?1 WHERE key='base_case_sha256'",
            [bad_value],
        )?;
        assert_error_contains(
            journal.base_case(),
            "base-case metadata must be a 64-character SHA-256 hash",
        )?;
        assert_error_contains(
            journal.overview(),
            "base-case metadata must be a 64-character SHA-256 hash",
        )?;
    }
    Ok(())
}

#[test]
fn chain_readers_reject_oversized_event_payloads_with_or_without_field_filters() -> TestResult {
    let mut filtered = EventSelector {
        kind: Some("observation".into()),
        ..Default::default()
    };
    filtered.fields.insert("result".into(), json!("observed"));

    let oversized_json = {
        let mut changed = event(1, "observation", "lan", "host");
        changed.fields = json!({"payload":"x".repeat(READER_BUDGET * 4)});
        serde_json::to_string(&changed)?
    };
    let raw_oversized = "x".repeat(READER_BUDGET * 4);

    for (value, selector) in [
        (oversized_json, EventSelector::default()),
        (raw_oversized, filtered),
    ] {
        let dir = tempfile::tempdir()?;
        let mut journal = budgeted_journal(dir.path(), READER_BUDGET)?;
        journal.record_event(&event(1, "observation", "lan", "host"))?;
        open_db(dir.path())?.execute("UPDATE events SET value=?1", [value])?;
        let plan = ChainPlan {
            steps: vec![selector],
            same_actor: false,
            max_gap_ticks: None,
            limit: Some(1),
            joins: Vec::new(),
            max_elapsed_ms: ChainDeadline::unlimited(),
        };
        assert_error_contains(
            journal.visit_chains(&plan, |_| Ok(())),
            "event exceeds configured metadata reader budget",
        )?;
    }
    Ok(())
}

#[test]
fn readers_oversized_binding_origin_loading() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut journal = budgeted_journal(dir.path(), 1024)?;
    let id = journal.record(&default_hypothesis())?;
    journal.record_check(
        &id,
        &Check {
            kind: CheckKind::Structural,
            outcome: CheckOutcome::Pass,
            explanation: "supporting evidence was checked".into(),
        },
        b"evidence",
    )?;
    let connection = open_db(dir.path())?;
    let identity: String = connection.query_row(
        "SELECT identity FROM checks WHERE hypothesis=?1",
        [&id],
        |row| row.get(0),
    )?;
    connection.pragma_update(None, "ignore_check_constraints", "ON")?;
    connection.execute(
        "UPDATE checks SET binding_origin=?1",
        ["x".repeat(OVERSIZED_COLUMN_BYTES)],
    )?;

    let expected = "check exceeds configured metadata reader budget";
    assert_error_contains(journal.entry(&id), expected)?;
    assert_error_contains(journal.visit_checks(&id, 0, None, |_| Ok(())), expected)?;
    assert!(journal.verify().is_err());
    assert_error_contains(journal.write_evidence("1", &mut Vec::new()), expected)?;
    assert_error_contains(journal.write_evidence(&identity, &mut Vec::new()), expected)?;
    Ok(())
}

#[test]
fn evidence_larger_metadata_budget_exported() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut journal = budgeted_journal(dir.path(), READER_BUDGET)?;
    let id = journal.record(&default_hypothesis())?;
    let evidence = (0..STREAMED_EVIDENCE_BYTES)
        .map(|index| u8::try_from(index % 251))
        .collect::<Result<Vec<_>, _>>()?;
    journal.record_check(
        &id,
        &Check {
            kind: CheckKind::Structural,
            outcome: CheckOutcome::Pass,
            explanation: "large evidence remains streamable".into(),
        },
        &evidence,
    )?;
    let evidence_hash = l2_core::hex::encode_hex(&Sha256::digest(&evidence));

    assert!(evidence.len() > READER_BUDGET);
    for reference in ["1", evidence_hash.as_str()] {
        let mut exported = Vec::new();
        assert_eq!(
            journal.write_evidence(reference, &mut exported)?,
            u64::try_from(evidence.len())?
        );
        assert_eq!(exported, evidence);
    }
    Ok(())
}

#[test]
fn object_reader_loading_output_bytes() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut case = Case::new();
    let node = case.add_bytes_node("sample", b"abc", Vec::new(), json!({}))?;
    let mut journal = Journal::create(dir.path(), &case, JournalOptions::default())?;
    let id = journal.derive(DerivationInput::BaseNode(node), &reverse_recipe())?;
    let entry = journal.entry(&id)?;
    let output_hash = entry
        .output_sha256
        .ok_or("derivation output hash is missing")?;
    let receipt_hash = entry
        .receipt_sha256
        .ok_or("derivation receipt hash is missing")?;
    let too_large = vec![0_u8; l2_workbench::derivation::MAX_OUTPUT_BYTES + 1];
    let connection = open_db(dir.path())?;
    let receipt: Vec<u8> = connection.query_row(
        "SELECT bytes FROM objects WHERE sha256=?1",
        [&receipt_hash],
        |row| row.get(0),
    )?;
    let mut receipt: serde_json::Value = serde_json::from_slice(&receipt)?;
    receipt
        .as_object_mut()
        .ok_or("derivation receipt must be a JSON object")?
        .insert("output_length".into(), json!(too_large.len()));
    let receipt = serde_json::to_vec(&receipt)?;
    let updated_receipt_hash = l2_workbench::sha256(&receipt);
    connection.execute(
        "INSERT INTO objects(sha256,bytes) VALUES(?1,?2)",
        rusqlite::params![updated_receipt_hash, receipt],
    )?;
    connection.execute(
        "UPDATE hypotheses SET receipt=?1 WHERE id=?2",
        rusqlite::params![updated_receipt_hash, id],
    )?;
    connection.execute(
        "UPDATE objects SET bytes=?1 WHERE sha256=?2",
        rusqlite::params![too_large, output_hash],
    )?;

    assert_error_contains(
        journal.output(&id),
        "stored object exceeds this reader's allocation budget",
    )?;
    Ok(())
}
