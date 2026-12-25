use crate::capture_paths::CapturePaths;
use std::{error::Error, fs, process::Command};

pub const WIRED: &str = r#"[[steps]]
kind = "wired"
capture = "lldp.pcap"
output = "wired.json"
"#;

pub const WIFI: &str = r#"[[steps]]
kind = "wifi"
capture = "wifi-drift-radiotap.pcap"
output = "wifi.html"
"#;

pub const EXTENDED: &str = r#"version = 1
name = "Lab <scope>"
description = "Offline"
manifest = "run.json"
summary = "run.html"
resume = true
[limits]
max_parallel = 2

[[steps]]
id = "compare"
kind = "baseline-compare"
depends_on = ["snapshot"]
capture = "lldp.pcap"
baseline = "base.json"
output = "compare.txt"

[[steps]]
id = "snapshot"
kind = "baseline-create"
capture = "lldp.pcap"
output = "base.json"

[[steps]]
id = "fields"
kind = "fields"
packet = 1
capture = "lldp.pcap"
output = "fields.json"
"#;

pub const HISTORY: &str = r#"[[steps]]
kind = "history"
capture = "lldp.pcap"
window_ms = 250
output = "history.json"
[[steps]]
kind = "air-history"
capture = "wifi-drift-radiotap.pcap"
output = "air.txt"
"#;

pub const SELECT: &str = r#"[[steps]]
kind = "fields"
capture = "wifi-drift-radiotap.pcap"
packet = 1
also = [2]
compare = 1
compare_capture = "lldp.pcap"
fields = ["capture.link_type"]
output = "selected.json"
"#;

pub fn run(files: &CapturePaths, plan: &str, check: bool, code: i32) -> Result<(), Box<dyn Error>> {
    let path = files.path("plan.toml");
    fs::write(&path, plan)?;
    let mut command = Command::new(env!("CARGO_BIN_EXE_l2solver"));
    command.arg("playbook").arg(path);
    if check {
        command.arg("--check");
    }
    let result = command.output()?;
    assert_eq!(result.status.code(), Some(code), "{result:?}");
    Ok(())
}

pub fn generated_reports_plan(resume: bool) -> String {
    format!(
        r#"version = 1
resume = {resume}
{WIRED}id = "a"
profile = "standard"
{}id = "b"
[[steps]]
kind = "inspect"
capture = "lldp.pcap"
output = "inspect.txt"
[[steps]]
kind = "report-validate"
report = "wired.json"
depends_on = ["a"]
output = "valid.json"
[[steps]]
kind = "aggregate"
sensors = {{ a = "wired.json", b = "second.json" }}
depends_on = ["a","b"]
output = "total.json"
"#,
        WIRED.replace("wired.json", "second.json")
    )
}

pub fn rejects_legacy_receipt(
    files: &CapturePaths,
    name: &str,
    current: u8,
    previous: Option<u8>,
) -> Result<(), Box<dyn Error>> {
    let path = files.path(&format!("{name}.receipt.json"));
    let original = fs::read(&path)?;
    let output = fs::read(files.path(name))?;
    let mut checkpoint: serde_json::Value = serde_json::from_slice(&original)?;
    let receipt = checkpoint
        .get_mut("receipt")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or("missing receipt")?;
    let revision = receipt.remove("action_revision");
    if let Some(previous) = previous {
        receipt.insert("action_revision".into(), previous.into());
    }
    let legacy = serde_json::to_vec(&checkpoint)?;
    fs::write(&path, &legacy)?;
    for check in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_l2solver"));
        command.arg("playbook").arg(files.path("plan.toml"));
        if check {
            command.arg("--check");
        }
        let result = command.output()?;
        assert_eq!(result.status.code(), Some(1), "{name}");
        // Check the diagnostic so a stale checksum alone cannot satisfy the test
        assert!(String::from_utf8(result.stderr)?.contains("action revision"));
        assert_eq!(fs::read(&path)?, legacy);
        assert_eq!(fs::read(files.path(name))?, output);
    }
    assert_eq!(revision, Some(current.into()));
    fs::write(path, original)?;
    Ok(())
}
