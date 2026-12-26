use crate::capture_paths::CapturePaths;
use crate::support::{HISTORY, SELECT, generated_reports_plan, run};
use std::{error::Error, fs};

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
