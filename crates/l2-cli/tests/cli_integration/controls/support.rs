use serde_json::{Value, json};
use std::{
    error::Error,
    fs,
    process::{Command, Output},
};

pub(super) type Result<T> = std::result::Result<T, Box<dyn Error>>;

pub(super) fn claim(control: &str, role: &str, state: &str, source: &str) -> Value {
    json!({"scope":"west","control":control,"role":role,"state":state,
        "source":source,"sha256":"a".repeat(64)})
}

pub(super) fn snapshot(claims: &[Value]) -> Value {
    json!({"schema":"control-evidence-v1","claims":claims})
}

pub(super) fn run(current: &str, previous: Option<&str>, format: &str) -> Result<Output> {
    let dir = tempfile::tempdir()?;
    fs::write(dir.path().join("current"), current)?;
    let mut command = Command::new(env!("CARGO_BIN_EXE_l2solver"));
    command
        .current_dir(dir.path())
        .args(["controls", "current", "--format", format]);
    if let Some(old) = previous {
        fs::write(dir.path().join("old"), old)?;
        command.args(["--previous", "old"]);
    }
    Ok(command.output()?)
}

pub(super) fn policy() -> Value {
    json!({
        "schema":"control-evidence-v2","as_of":100,"profile":"local",
        "profiles":[
            {"id":"base","version":1,"rules":[
                {"scope":"west","control":"a","required":["declared"]},
                {"scope":"west","control":"b","required":["verified"]}]},
            {"id":"local","version":2,"extends":"base","rules":[
                {"scope":"west","control":"a","required":["observed","verified"]}]}
        ],
        "claims":[claim("a","observed","enabled","log")],
        "exceptions":[{"scope":"west","control":"a","justification":"pending_review","expires":101}]
    })
}

pub(super) fn report(input: &Value, previous: Option<&str>) -> Result<Value> {
    let output = run(&input.to_string(), previous, "json")?;
    assert!(output.status.success(), "{output:?}");
    Ok(serde_json::from_slice(&output.stdout)?)
}

pub(super) fn event(kind: &str, time: u64) -> Value {
    json!({"origin":kind,"at":time,"scope":"west","control":"a","state":"enabled","sha256":"b".repeat(64)})
}
