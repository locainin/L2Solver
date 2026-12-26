use super::helpers::{check_with_outcome, create_legacy_fixture, downgrade_legacy_schema, model};
use crate::support::TestResult;
use l2_workbench::{
    evidence::Case,
    journal::{Check, CheckBindingOrigin, CheckKind, CheckOutcome, Journal, JournalOptions},
    sha256,
};
use rusqlite::Connection;
use serde_json::json;
use std::{
    fs,
    io::{Cursor, Write},
};

#[test]
fn v1_migration_legacy_binding_unverified() -> TestResult {
    let source = tempfile::tempdir()?;
    let (hypothesis, derived) = create_legacy_fixture(source.path(), 1, CheckOutcome::Pass)?;
    let original_database = fs::read(source.path().join("journal.sqlite"))?;
    let original_case = fs::read(source.path().join("base-case.json"))?;
    let destination = tempfile::tempdir()?;

    Journal::migrate_copy(source.path(), destination.path(), JournalOptions::default())?;
    let migrated = Journal::open(destination.path(), JournalOptions::default())?;
    migrated.verify()?;
    let entry = migrated.entry(&hypothesis)?;
    assert_eq!(entry.checks.len(), 1);
    assert_eq!(
        entry
            .checks
            .first()
            .ok_or("missing migrated check")?
            .binding_origin,
        CheckBindingOrigin::LegacyUnverified
    );
    assert_eq!(entry.conclusion, "unresolved");
    let legacy_check = entry.checks.first().ok_or("missing legacy check")?;
    let mut evidence = Cursor::new(Vec::new());
    migrated.write_evidence(&legacy_check.identity, &mut evidence)?;
    assert_eq!(evidence.into_inner(), b"retained check evidence");
    assert_eq!(migrated.output(&derived)?, b"cba");
    let overview = migrated.overview()?;
    assert_eq!(overview.events, 1);
    assert!(
        overview.limitations.iter().any(|limitation| {
            limitation.contains("Legacy-unverified checks remain in history")
        })
    );
    assert_eq!(
        fs::read(source.path().join("journal.sqlite"))?,
        original_database
    );
    assert_eq!(
        fs::read(source.path().join("base-case.json"))?,
        original_case
    );
    let old_version: u32 = Connection::open(source.path().join("journal.sqlite"))?
        .pragma_query_value(None, "user_version", |row| row.get(0))?;
    assert_eq!(old_version, 1);
    Ok(())
}

#[test]
fn migration_oversized_case_hash_loading() -> TestResult {
    let source = tempfile::tempdir()?;
    create_legacy_fixture(source.path(), 2, CheckOutcome::Pass)?;
    let connection = Connection::open(source.path().join("journal.sqlite"))?;
    connection.execute(
        "UPDATE metadata SET value=?1 WHERE key='base_case_sha256'",
        ["x".repeat(65_536)],
    )?;
    drop(connection);
    let destination = tempfile::tempdir()?;

    let error = match Journal::migrate_copy(
        source.path(),
        destination.path(),
        JournalOptions {
            max_entry_bytes: 1024,
            ..JournalOptions::default()
        },
    ) {
        Err(error) => error.to_string(),
        Ok(()) => return Err("migration accepted oversized base-case metadata".into()),
    };
    assert!(error.contains("base-case metadata must be a 64-character SHA-256 hash"));
    Ok(())
}

#[test]
fn legacy_failure_not_migrated_hypothesis() -> TestResult {
    let source = tempfile::tempdir()?;
    let (hypothesis, _) = create_legacy_fixture(source.path(), 1, CheckOutcome::Fail)?;
    let destination = tempfile::tempdir()?;

    Journal::migrate_copy(source.path(), destination.path(), JournalOptions::default())?;
    let migrated = Journal::open_readonly(destination.path(), JournalOptions::default())?;
    let entry = migrated.entry(&hypothesis)?;

    assert_eq!(entry.conclusion, "unresolved");
    assert_eq!(
        entry.checks.first().map(|check| check.check.outcome),
        Some(CheckOutcome::Fail)
    );
    assert_eq!(
        entry.checks.first().map(|check| check.binding_origin),
        Some(CheckBindingOrigin::LegacyUnverified)
    );
    Ok(())
}

#[test]
fn recorded_checks_control_conclusion_migration() -> TestResult {
    for (legacy_outcome, recorded_outcome, expected_conclusion) in [
        (
            CheckOutcome::Fail,
            CheckOutcome::Pass,
            "best_supported_under_recorded_checks",
        ),
        (
            CheckOutcome::Pass,
            CheckOutcome::Fail,
            "falsified_under_recorded_checks",
        ),
    ] {
        let source = tempfile::tempdir()?;
        let (hypothesis, _) = create_legacy_fixture(source.path(), 1, legacy_outcome)?;
        let destination = tempfile::tempdir()?;

        Journal::migrate_copy(source.path(), destination.path(), JournalOptions::default())?;
        let mut migrated = Journal::open(destination.path(), JournalOptions::default())?;
        assert_eq!(migrated.entry(&hypothesis)?.conclusion, "unresolved");

        let mut current_check = check_with_outcome(recorded_outcome);
        current_check.explanation = "new evidence bound after migration".into();
        migrated.record_check(&hypothesis, &current_check, b"newly bound evidence")?;

        let entry = migrated.entry(&hypothesis)?;
        assert_eq!(entry.conclusion, expected_conclusion);
        assert_eq!(entry.checks.len(), 2);
        assert_eq!(
            entry.checks.first().map(|check| check.binding_origin),
            Some(CheckBindingOrigin::LegacyUnverified)
        );
        assert_eq!(
            entry.checks.get(1).map(|check| check.binding_origin),
            Some(CheckBindingOrigin::Recorded)
        );
    }
    Ok(())
}

#[test]
fn ranks_recorded_pass_legacy() -> TestResult {
    let (legacy, recorded, reviewed) = review_order_for_migrated_pair(CheckOutcome::Pass, false)?;
    assert_eq!(reviewed.first(), Some(&recorded));
    assert!(reviewed.contains(&legacy));
    Ok(())
}

#[test]
fn not_rank_failure_recorded() -> TestResult {
    let (legacy, recorded, reviewed) = review_order_for_migrated_pair(CheckOutcome::Fail, true)?;
    assert_eq!(reviewed.first(), Some(&legacy));
    assert!(reviewed.contains(&recorded));
    Ok(())
}

fn review_order_for_migrated_pair(
    outcome: CheckOutcome,
    legacy_is_larger: bool,
) -> TestResult<(String, String, Vec<String>)> {
    let source = tempfile::tempdir()?;
    let mut journal = Journal::create(source.path(), &Case::new(), JournalOptions::default())?;
    let mut first = model();
    first.input = json!({"source":0});
    let mut second = model();
    second.input = json!({"source":1});
    let first_id = journal.record(&first)?;
    let second_id = journal.record(&second)?;
    let (lower_id, higher_id) = if first_id < second_id {
        (first_id, second_id)
    } else {
        (second_id, first_id)
    };
    let (legacy, recorded) = if legacy_is_larger {
        (higher_id, lower_id)
    } else {
        (lower_id, higher_id)
    };
    journal.record_check(
        &legacy,
        &check_with_outcome(outcome),
        b"legacy check evidence",
    )?;
    drop(journal);
    downgrade_legacy_schema(source.path(), 1)?;

    let destination = tempfile::tempdir()?;
    Journal::migrate_copy(source.path(), destination.path(), JournalOptions::default())?;
    let mut migrated = Journal::open(destination.path(), JournalOptions::default())?;
    migrated.record_check(
        &recorded,
        &check_with_outcome(outcome),
        b"current check evidence",
    )?;

    let mut reviewed = Vec::new();
    migrated.visit_review(None, |entry| {
        reviewed.push(entry.id);
        Ok(())
    })?;
    Ok((legacy, recorded, reviewed))
}

#[test]
fn failed_v1_original_database_unchanged() -> TestResult {
    let source = tempfile::tempdir()?;
    let (_hypothesis, _) = create_legacy_fixture(source.path(), 1, CheckOutcome::Pass)?;
    let connection = Connection::open(source.path().join("journal.sqlite"))?;
    connection.execute("UPDATE checks SET value='not json'", [])?;
    drop(connection);
    let original_database = fs::read(source.path().join("journal.sqlite"))?;
    let destination = tempfile::tempdir()?;

    assert!(
        Journal::migrate_copy(source.path(), destination.path(), JournalOptions::default())
            .is_err()
    );
    assert_eq!(
        fs::read(source.path().join("journal.sqlite"))?,
        original_database
    );
    let old_version: u32 = Connection::open(source.path().join("journal.sqlite"))?
        .pragma_query_value(None, "user_version", |row| row.get(0))?;
    assert_eq!(old_version, 1);
    Ok(())
}

#[test]
fn migration_oversized_hashes_loading() -> TestResult {
    let cases: &[(u32, &str)] = &[
        (1, "hypothesis"),
        (1, "evidence"),
        (2, "hypothesis"),
        (2, "identity"),
        (2, "evidence"),
    ];
    for (version, column) in cases {
        let source = tempfile::tempdir()?;
        create_legacy_fixture(source.path(), *version, CheckOutcome::Pass)?;
        let connection = Connection::open(source.path().join("journal.sqlite"))?;
        // Permit this fixture to contain the invalid reference checked by migration
        connection.pragma_update(None, "foreign_keys", false)?;
        connection.execute(
            &format!("UPDATE checks SET {column}=?1"),
            ["x".repeat(65_536)],
        )?;
        drop(connection);
        let destination = tempfile::tempdir()?;

        let Err(error) =
            Journal::migrate_copy(source.path(), destination.path(), JournalOptions::default())
        else {
            return Err("migration accepted an oversized check hash".into());
        };
        assert!(
            error.to_string().contains(&format!(
                "legacy check {column} must be a 64-character SHA-256 hash"
            )),
            "unexpected migration error for version {version} {column}: {error}"
        );
    }
    Ok(())
}

#[test]
fn migration_oversized_values_decoding_json() -> TestResult {
    for version in [1, 2] {
        let source = tempfile::tempdir()?;
        create_legacy_fixture(source.path(), version, CheckOutcome::Pass)?;
        let connection = Connection::open(source.path().join("journal.sqlite"))?;
        connection.execute("UPDATE checks SET value=?1", ["[".repeat(65_536)])?;
        drop(connection);
        let destination = tempfile::tempdir()?;

        let Err(error) = Journal::migrate_copy(
            source.path(),
            destination.path(),
            JournalOptions {
                max_entry_bytes: 1024,
                ..JournalOptions::default()
            },
        ) else {
            return Err("migration accepted an oversized check value".into());
        };
        assert!(
            error
                .to_string()
                .contains("legacy check exceeds the migration metadata budget"),
            "unexpected migration error for version {version}: {error}"
        );
    }
    Ok(())
}

#[test]
fn migration_accepts_exact_metadata_budget() -> TestResult {
    for version in [1, 2] {
        let source = tempfile::tempdir()?;
        let mut journal = Journal::create(source.path(), &Case::new(), JournalOptions::default())?;
        let hypothesis = journal.record(&model())?;
        let check = Check {
            kind: CheckKind::Structural,
            outcome: CheckOutcome::Pass,
            explanation: "x".repeat(4096),
        };
        journal.record_check(&hypothesis, &check, b"boundary evidence")?;
        drop(journal);
        downgrade_legacy_schema(source.path(), version)?;
        let connection = Connection::open(source.path().join("journal.sqlite"))?;
        let value_length: usize = connection.query_row(
            "SELECT length(CAST(value AS BLOB)) FROM checks",
            [],
            |row| row.get(0),
        )?;
        drop(connection);
        let destination = tempfile::tempdir()?;

        Journal::migrate_copy(
            source.path(),
            destination.path(),
            JournalOptions {
                max_entry_bytes: value_length,
                ..JournalOptions::default()
            },
        )?;
        Journal::open_readonly(
            destination.path(),
            JournalOptions {
                max_entry_bytes: value_length,
                ..JournalOptions::default()
            },
        )?
        .verify()?;
    }
    Ok(())
}

#[test]
fn migration_accepts_exact_file_budget() -> TestResult {
    let source = tempfile::tempdir()?;
    create_legacy_fixture(source.path(), 2, CheckOutcome::Pass)?;
    let base_path = source.path().join("base-case.json");
    let current_length = usize::try_from(fs::metadata(&base_path)?.len())?;
    let padding_length = l2_workbench::evidence::MAX_CASE_JSON_BYTES
        .checked_sub(current_length)
        .ok_or("base-case fixture already exceeds its file budget")?;
    let mut base = fs::OpenOptions::new().append(true).open(&base_path)?;
    let padding = vec![b' '; 64 * 1024].into_boxed_slice();
    let mut remaining = padding_length;
    while remaining != 0 {
        let count = remaining.min(padding.len());
        base.write_all(
            padding
                .get(..count)
                .ok_or("padding chunk exceeds its buffer")?,
        )?;
        remaining -= count;
    }
    base.sync_all()?;
    drop(base);
    let bytes = fs::read(&base_path)?;
    assert_eq!(bytes.len(), l2_workbench::evidence::MAX_CASE_JSON_BYTES);
    let connection = Connection::open(source.path().join("journal.sqlite"))?;
    connection.execute(
        "UPDATE metadata SET value=?1 WHERE key='base_case_sha256'",
        [sha256(&bytes)],
    )?;
    drop(connection);
    let destination = tempfile::tempdir()?;

    Journal::migrate_copy(source.path(), destination.path(), JournalOptions::default())?;
    Journal::open_readonly(destination.path(), JournalOptions::default())?.verify()?;
    Ok(())
}

#[test]
fn v2_migration_recorded_bindings() -> TestResult {
    let source = tempfile::tempdir()?;
    let (hypothesis, _derived) = create_legacy_fixture(source.path(), 2, CheckOutcome::Pass)?;
    let original_database = fs::read(source.path().join("journal.sqlite"))?;
    let destination = tempfile::tempdir()?;

    Journal::migrate_copy(source.path(), destination.path(), JournalOptions::default())?;
    let migrated = Journal::open_readonly(destination.path(), JournalOptions::default())?;
    migrated.verify()?;
    let migrated_check = migrated
        .entry(&hypothesis)?
        .checks
        .into_iter()
        .next()
        .ok_or("missing migrated check")?;
    assert_eq!(migrated_check.binding_origin, CheckBindingOrigin::Recorded);
    assert_eq!(
        fs::read(source.path().join("journal.sqlite"))?,
        original_database
    );
    let old_version: u32 = Connection::open(source.path().join("journal.sqlite"))?
        .pragma_query_value(None, "user_version", |row| row.get(0))?;
    assert_eq!(old_version, 2);
    Ok(())
}
