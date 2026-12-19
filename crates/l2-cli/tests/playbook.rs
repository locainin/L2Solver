#![cfg(feature = "playbook")]

#[path = "../../../tests/fixtures/capture_paths.rs"]
mod capture_paths;
#[path = "../../../tests/fixtures/captures.rs"]
pub mod captures;

use capture_paths::CapturePaths;
use std::{error::Error, fs, process::Command};

const WIRED: &str = r#"[[steps]]
kind = "wired"
capture = "lldp.pcap"
output = "wired.json"
"#;
const WIFI: &str = r#"[[steps]]
kind = "wifi"
capture = "wifi-drift-radiotap.pcap"
output = "wifi.html"
"#;

fn run(files: &CapturePaths, plan: &str, check: bool, code: i32) -> Result<(), Box<dyn Error>> {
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

#[test]
fn check_then_publish() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    let plan = format!("version = 1\n{WIRED}{WIFI}");
    run(&files, &plan, true, 0)?;
    assert!(!files.path("wired.json").exists());
    assert!(!files.path("wifi.html").exists());
    run(&files, &plan, false, 3)?;
    let report: serde_json::Value = serde_json::from_slice(&fs::read(files.path("wired.json"))?)?;
    assert_eq!(report.get("analysis_complete"), Some(&true.into()));
    assert!(fs::read_to_string(files.path("wifi.html"))?.starts_with("<!doctype html>"));
    Ok(())
}

#[test]
fn findings_follow_policy() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    fs::write(files.path("policy.json"), r#"{"allow_untagged":false}"#)?;
    let plan = format!("version = 1\nfail_on_findings = true\n{WIRED}policy = 'policy.json'\n");
    run(&files, &plan, false, 4)?;
    assert!(files.path("wired.json").is_file());
    Ok(())
}

#[test]
fn preflight_preserves_existing_files() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    fs::write(files.path("wifi.html"), "original")?;
    run(&files, &format!("version = 1\n{WIRED}{WIFI}"), false, 1)?;
    assert!(!files.path("wired.json").exists());
    assert_eq!(fs::read_to_string(files.path("wifi.html"))?, "original");
    Ok(())
}

#[test]
fn rejects_invalid_plans() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    fs::write(files.path("bad.pcap"), b"invalid")?;
    for plan in [
        "version = 1\nsteps = []".to_owned(),
        format!("version = 2\n{WIRED}"),
        format!("version = 1\nremote = true\n{WIRED}"),
        format!("version = 1\n{WIRED}interface = 'eth0'"),
        format!("version = 1\n{WIRED}{WIRED}"),
        format!("version = 1\n{WIRED}#{}", "x".repeat(65536)),
        format!("version = 1\n{WIRED}policy = 'bad.pcap'"),
    ] {
        run(&files, &plan, true, 1)?;
    }
    for (old, new) in [
        ("wired", "active"),
        ("lldp.pcap", "-"),
        ("lldp.pcap", "../outside"),
        ("lldp.pcap", "https://example.org/file"),
        ("lldp.pcap", "bad.pcap"),
        ("wired.json", "out.txt"),
    ] {
        run(
            &files,
            &format!("version = 1\n{}", WIRED.replace(old, new)),
            true,
            1,
        )?;
    }
    assert!(!files.path("wired.json").exists());
    Ok(())
}

#[test]
fn step_limit_and_status_precedence() -> Result<(), Box<dyn Error>> {
    use std::fmt::Write;
    let files = CapturePaths::new()?;
    fs::write(files.path("policy.json"), r#"{"allow_untagged":false}"#)?;
    let mut plan = format!("version = 1\nfail_on_findings = true\n{WIFI}");
    for index in 1..16 {
        writeln!(
            plan,
            "{}policy = 'policy.json'",
            WIRED.replace("wired.json", &format!("{index}.json"))
        )?;
    }
    run(&files, &format!("{plan}{WIRED}"), true, 1)?;
    run(&files, &plan, false, 3)?;
    assert!(files.path("15.json").is_file());
    Ok(())
}

#[test]
fn malformed_capture_leaves_no_report() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    fs::write(files.path("lldp.pcap"), b"invalid")?;
    run(&files, &format!("version = 1\n{WIRED}"), false, 1)?;
    assert!(!files.path("wired.json").exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn rejects_symlinks() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    std::os::unix::fs::symlink("lldp.pcap", files.path("alias.pcap"))?;
    run(
        &files,
        &format!("version = 1\n{}", WIRED.replace("lldp.pcap", "alias.pcap")),
        true,
        1,
    )?;
    std::os::unix::fs::symlink("missing", files.path("wired.json"))?;
    run(&files, &format!("version = 1\n{WIRED}"), false, 1)?;
    assert!(!files.path("missing").exists());
    Ok(())
}

#[test]
fn local_names_with_spaces() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    fs::rename(files.path("lldp.pcap"), files.path("floor 1.pcap"))?;
    let plan = WIRED
        .replace("lldp.pcap", "floor 1.pcap")
        .replace("wired.json", "floor 1.html");
    run(&files, &format!("version = 1\n{plan}"), false, 0)?;
    assert!(files.path("floor 1.html").is_file());
    Ok(())
}

const EXTENDED: &str = r#"version = 1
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

#[test]
fn verifies_resume_and_dependency_order() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    run(&files, EXTENDED, true, 0)?;
    for name in [
        "run.json",
        "run.html",
        "base.json",
        "compare.txt",
        "fields.json",
    ] {
        assert!(!files.path(name).exists());
    }
    run(&files, EXTENDED, false, 0)?;
    let bytes = fs::read(files.path("run.json"))?;
    let manifest: serde_json::Value = serde_json::from_slice(&bytes)?;
    assert_eq!(manifest.get("outcome"), Some(&"completed".into()));
    assert_eq!(manifest.pointer("/steps/0/id"), Some(&"snapshot".into()));
    assert_eq!(manifest.pointer("/steps/2/id"), Some(&"compare".into()));
    assert!(fs::read_to_string(files.path("run.html"))?.contains("Lab &lt;scope&gt;"));
    run(&files, EXTENDED, false, 0)?;
    assert_eq!(fs::read(files.path("run.json"))?, bytes);
    fs::write(files.path("fields.json"), "changed")?;
    run(&files, EXTENDED, false, 1)?;
    assert_eq!(fs::read_to_string(files.path("fields.json"))?, "changed");
    Ok(())
}

#[test]
fn rejects_bad_graph_and_limits() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    for plan in [
        EXTENDED.replace("id = \"snapshot\"", "id = \"compare\""),
        EXTENDED.replace(
            "id = \"snapshot\"",
            "id = \"snapshot\"\ndepends_on = ['compare']",
        ),
        EXTENDED.replace("[\"snapshot\"]", "[]"),
        EXTENDED.replace("[\"snapshot\"]", "['missing']"),
        EXTENDED.replace("max_parallel = 2", "max_parallel = 0"),
        EXTENDED.replace("max_parallel = 2", "max_input_bytes = 1"),
        EXTENDED.replace("max_parallel = 2", "max_output_bytes = 1"),
        EXTENDED.replace("run.json", "fields.json"),
    ] {
        run(&files, &plan, true, 1)?;
    }
    Ok(())
}

#[test]
fn continues_only_independent_work() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    fs::write(files.path("bad.pcap"), "invalid")?;
    let plan = format!(
        "version = 1\non_failure = 'continue'\nmanifest = 'run.json'\n{}id = 'broken'\n{WIFI}depends_on = ['broken']\n{WIRED}",
        WIRED
            .replace("lldp.pcap", "bad.pcap")
            .replace("wired.json", "bad.json")
    );
    run(&files, &plan, false, 1)?;
    assert!(files.path("wired.json").exists());
    assert!(!files.path("wifi.html").exists());
    let report = fs::read_to_string(files.path("run.json"))?;
    assert!(report.contains("blocked") && report.contains("failed"));
    let value: serde_json::Value = serde_json::from_str(&report)?;
    assert_eq!(value.get("outcome"), Some(&"failed".into()));
    Ok(())
}

fn generated_reports_plan(resume: bool) -> String {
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

#[test]
fn checks_generated_reports() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    let plan = generated_reports_plan(false);
    run(&files, &plan, true, 0)?;
    assert!(!files.path("total.json").exists());
    run(&files, &plan, false, 0)?;
    let total: serde_json::Value = serde_json::from_slice(&fs::read(files.path("total.json"))?)?;
    assert_eq!(
        total
            .get("sensors")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(2)
    );
    assert!(fs::read_to_string(files.path("inspect.txt"))?.contains("Capture inspection"));
    Ok(())
}

#[test]
fn resumes_after_failure_and_rejects_changed_inputs() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    let plan = format!(
        "version = 1\nresume = true\n{WIRED}{}",
        WIRED
            .replace("wired.json", "next.json")
            .replace("lldp.pcap", "next.pcap")
    );
    fs::write(files.path("next.pcap"), "invalid")?;
    run(&files, &plan, false, 1)?;
    assert!(files.path("wired.json").exists());
    fs::copy(files.path("lldp.pcap"), files.path("next.pcap"))?;
    run(&files, &plan, false, 0)?;
    fs::write(files.path("lldp.pcap"), "changed")?;
    run(&files, &plan, false, 1)?;
    Ok(())
}

#[test]
fn restores_missing_output_only_when_receipt_matches() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    let plan = format!("version = 1\nresume = true\n{WIRED}");
    run(&files, &plan, false, 0)?;
    let path = files.path("wired.json");
    let bytes = fs::read(&path)?;
    fs::remove_file(&path)?;
    run(&files, &plan, false, 0)?;
    assert_eq!(fs::read(&path)?, bytes);
    let receipt = files.path("wired.json.receipt.json");
    let text = fs::read_to_string(&receipt)?;
    fs::write(
        receipt,
        text.replace("\"complete\":true", "\"complete\":false"),
    )?;
    run(&files, &plan, false, 1)?;
    Ok(())
}

#[test]
fn example_checks_without_publication() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    run(&files, include_str!("../playbooks/offline.toml"), true, 0)?;
    run(&files, include_str!("../playbooks/wireless.toml"), true, 0)?;
    assert!(!files.path("wireless-plan.json").exists());
    assert!(!files.path("schedule.json").exists());
    assert!(!files.path("manifest.json").exists());
    assert!(!files.path("inventory.json.receipt.json").exists());
    Ok(())
}

#[test]
fn rejects_ambiguous_steps() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    for plan in [
        EXTENDED.replace("id = \"fields\"", "id = ''"),
        EXTENDED.replace("[\"snapshot\"]", "['snapshot','snapshot']"),
        EXTENDED.replace("packet = 1", "packet = 0"),
        EXTENDED.replace("packet = 1", "packet = 1\nshell = 'echo'"),
        EXTENDED.replace("packet = 1", "packet = 1\ncompare = 1000001"),
        EXTENDED.replace("fields.json", "base.json.receipt.json"),
        EXTENDED.replace("max_parallel = 2", "max_parallel = 5"),
        EXTENDED.replace("max_parallel = 2", "max_output_bytes = 33554433"),
    ] {
        run(&files, &plan, true, 1)?;
    }
    Ok(())
}

#[test]
fn resume_rejects_unverified_outputs_before_running() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    fs::write(files.path("compare.txt"), "unverified")?;
    run(&files, EXTENDED, false, 1)?;
    assert!(!files.path("base.json").exists());
    assert!(!files.path("fields.json").exists());
    Ok(())
}

#[test]
fn stop_blocks_later_batches() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    let plan = format!("version = 1\non_failure = 'continue'\n{WIRED}on_failure = 'stop'\n{WIFI}");
    fs::write(files.path("lldp.pcap"), "invalid")?;
    run(&files, &plan, false, 1)?;
    assert!(!files.path("wifi.html").exists());
    Ok(())
}

#[test]
fn resumed_findings_keep_exit_status() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    fs::write(files.path("policy.json"), r#"{"allow_untagged":false}"#)?;
    let plan = format!(
        "version = 1\nfail_on_findings = true\nresume = true\nsummary = 'all.html'\n{WIRED}policy = 'policy.json'\n"
    );
    run(&files, &plan, false, 4)?;
    assert!(fs::read_to_string(files.path("all.html"))?.contains("Overall result: findings"));
    run(&files, &plan, false, 4)?;
    run(
        &files,
        &plan.replace("true\nresume", "false\nresume"),
        false,
        1,
    )?;
    Ok(())
}

const HISTORY: &str = r#"[[steps]]
kind = "history"
capture = "lldp.pcap"
window_ms = 250
output = "history.json"
[[steps]]
kind = "air-history"
capture = "wifi-drift-radiotap.pcap"
output = "air.txt"
"#;

const SELECT: &str = r#"[[steps]]
kind = "fields"
capture = "wifi-drift-radiotap.pcap"
packet = 1
also = [2]
compare = 1
compare_capture = "lldp.pcap"
fields = ["capture.link_type"]
output = "selected.json"
"#;

#[test]
fn history_windows_and_formats() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    run(&files, &format!("version = 1\n{HISTORY}"), false, 0)?;
    let history: serde_json::Value =
        serde_json::from_slice(&fs::read(files.path("history.json"))?)?;
    assert_eq!(history.get("window_ms"), Some(&250.into()));
    assert!(fs::read_to_string(files.path("air.txt"))?.starts_with("air-history window_ms=1000 "));
    Ok(())
}

#[test]
fn resume_rejects_history_before_loss_tracking() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    let plan = format!("version = 1\nresume = true\n{HISTORY}");
    run(&files, &plan, false, 0)?;
    run(&files, &plan, false, 0)?;

    // Earlier builds of the same package version recorded success even with declared loss
    for name in ["history.json", "air.txt"] {
        rejects_legacy_receipt(&files, name, 2, None)?;
    }
    Ok(())
}

#[test]
fn resume_rejects_reports_before_forensic_count_checks() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    let plan = generated_reports_plan(true);
    run(&files, &plan, false, 0)?;
    run(&files, &plan, false, 0)?;
    run(&files, &plan, true, 0)?;

    for name in ["valid.json", "total.json"] {
        rejects_legacy_receipt(&files, name, 3, Some(2))?;
    }
    Ok(())
}

fn rejects_legacy_receipt(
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

#[test]
fn selected_fields_track_both_captures() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    let plan = format!("version = 1\nresume = true\n{SELECT}");
    run(&files, &plan, false, 0)?;
    let report: serde_json::Value =
        serde_json::from_slice(&fs::read(files.path("selected.json"))?)?;
    assert_eq!(report.pointer("/additional/0/index"), Some(&2.into()));
    assert_eq!(
        report
            .pointer("/packet/fields")
            .and_then(serde_json::Value::as_object)
            .map(serde_json::Map::len),
        Some(1)
    );
    assert_eq!(
        report.get("differences"),
        Some(&serde_json::json!(["capture.link_type"]))
    );
    fs::copy(files.path("short.pcap"), files.path("lldp.pcap"))?;
    run(&files, &plan, false, 1)?;
    Ok(())
}

#[test]
fn controls_track_previous_snapshot() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    let empty = r#"{"schema":"control-evidence-v1","claims":[]}"#;
    for name in ["current.json", "old.json"] {
        fs::write(files.path(name), empty)?;
    }
    let plan = r#"version = 1
resume = true
[[steps]]
kind = "controls"
file = "current.json"
previous = "old.json"
output = "controls.json"
"#;
    run(&files, plan, false, 0)?;
    let report: serde_json::Value =
        serde_json::from_slice(&fs::read(files.path("controls.json"))?)?;
    assert_eq!(report.get("history"), Some(&serde_json::json!([])));
    fs::write(files.path("old.json"), format!("{empty}\n"))?;
    run(&files, plan, false, 1)?;
    Ok(())
}

#[test]
fn rejects_invalid_options_before_publication() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    for invalid in [
        HISTORY.replace("250", "0"),
        HISTORY.replace("air.txt", "air.json"),
        HISTORY.replace("history.json", "history.txt"),
        SELECT.replace("compare = 1", ""),
        SELECT.replace("[2]", "[1]"),
        SELECT.replace("[2]", "[0]"),
        SELECT.replace("lldp.pcap", "../lldp.pcap"),
    ] {
        run(&files, &format!("version = 1\n{WIRED}{invalid}"), false, 1)?;
        assert!(!files.path("wired.json").exists());
    }
    Ok(())
}

#[test]
fn check_verifies_orphan_receipt() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    let plan = format!("version = 1\nresume = true\n{SELECT}");
    run(&files, &plan, false, 0)?;
    fs::remove_file(files.path("selected.json"))?;
    run(&files, &plan, true, 0)?;
    fs::copy(files.path("short.pcap"), files.path("lldp.pcap"))?;
    run(&files, &plan, true, 1)?;
    assert!(!files.path("selected.json").exists());
    Ok(())
}

#[test]
fn renders_html_fields_and_controls() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    fs::write(
        files.path("current.json"),
        r#"{"schema":"control-evidence-v1","claims":[]}"#,
    )?;
    let plan = format!(
        r#"version = 1
{}
[[steps]]
kind = "controls"
file = "current.json"
output = "controls.html"
"#,
        SELECT.replace("selected.json", "selected.html")
    );
    run(&files, &plan, false, 0)?;
    for name in ["selected.html", "controls.html"] {
        assert!(fs::read_to_string(files.path(name))?.starts_with("<!doctype html>"));
    }
    Ok(())
}

#[path = "playbook/resources.rs"]
mod resources;
