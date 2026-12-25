use crate::support::TestResult;
use l2_workbench::{
    derivation::{Operation, Recipe},
    journal::{Event, Hypothesis},
};
use serde_json::json;
use std::path::Path;

pub(super) fn event(packet: u64, kind: &str, scope: &str, actor: &str) -> Event {
    Event {
        source: "source-A".into(),
        scope: scope.into(),
        packet,
        kind: kind.into(),
        actor: Some(actor.into()),
        peer: None,
        clock: Some("clock-A".into()),
        ticks: Some(packet * 10),
        fields: json!({"result":"observed"}),
        ranges: Vec::new(),
    }
}

pub(super) fn hypothesis(title: &str) -> Hypothesis {
    Hypothesis {
        title: title.into(),
        input: json!({"source":"sample"}),
        operation: json!({"kind":"inspect"}),
        assumptions: Vec::new(),
    }
}

pub(super) fn reverse_recipe() -> Recipe {
    Recipe {
        steps: vec![Operation::Reverse {}],
        constraints: Vec::new(),
    }
}

pub(super) fn open_db(dir: &Path) -> rusqlite::Result<rusqlite::Connection> {
    rusqlite::Connection::open(dir.join("journal.sqlite"))
}

pub(super) fn assert_error_contains<T, E: std::fmt::Display>(
    result: Result<T, E>,
    expected: &str,
) -> TestResult {
    let message = match result {
        Err(error) => error.to_string(),
        Ok(_) => return Err(format!("expected error containing {expected:?}, got success").into()),
    };
    assert!(
        message.contains(expected),
        "expected error containing {expected:?}, got {message:?}"
    );
    Ok(())
}
