use super::support::{Result, history, save, versioned};
use crate::capture_paths::CapturePaths;
use serde_json::{Value, json};
use std::{fs, process::Command};

#[test]
fn correlates_without_deduplicating_frames() -> Result<()> {
    let paths = CapturePaths::new()?;
    save(&paths, "a", "lldp.pcap", false)?;
    fs::copy(paths.path("a"), paths.path("b"))?;
    let invoke = |format: &str| {
        Command::new(env!("CARGO_BIN_EXE_l2solver"))
            .current_dir(paths.path(""))
            .args([
                "aggregate",
                "--sensor",
                "west=a",
                "--sensor",
                "east=b",
                "--windows",
                "times.json",
                "--format",
                format,
            ])
            .output()
    };
    let mut windows = json!([
        {"label":"west","clock":"shared","start_ms":0,"end_ms":100,"uncertainty_ms":2},
        {"label":"east","clock":"shared","start_ms":90,"end_ms":200,"uncertainty_ms":3}
    ]);
    let write = |value: &Value| fs::write(paths.path("times.json"), value.to_string());
    write(&windows)?;
    let output = invoke("json")?;
    assert!(output.status.success(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(
        report.pointer("/pairs/0/identical_report"),
        Some(&json!(true))
    );
    assert_eq!(report.pointer("/pairs/0/relation"), Some(&json!("overlap")));
    assert_eq!(report.pointer("/pairs/0/min_overlap_ms"), Some(&json!(5)));
    assert_eq!(report.pointer("/pairs/0/max_overlap_ms"), Some(&json!(15)));
    for format in ["html", "csv"] {
        let out = invoke(format)?;
        let text = String::from_utf8(out.stdout)?;
        assert!(
            out.status.success()
                && text.contains("west")
                && text.contains("east")
                && text.contains("overlap")
        );
    }
    *windows.pointer_mut("/1/start_ms").ok_or("start")? = json!(104);
    write(&windows)?;
    let uncertain: Value = serde_json::from_slice(&invoke("json")?.stdout)?;
    assert_eq!(
        uncertain.pointer("/pairs/0/relation"),
        Some(&json!("uncertain"))
    );
    *windows.pointer_mut("/1/clock").ok_or("clock")? = json!("other");
    write(&windows)?;
    let unknown: Value = serde_json::from_slice(&invoke("json")?.stdout)?;
    assert_eq!(
        unknown.pointer("/pairs/0/relation"),
        Some(&json!("unknown"))
    );
    *windows.pointer_mut("/1/label").ok_or("label")? = json!("west");
    write(&windows)?;
    let invalid = invoke("json")?;
    assert!(!invalid.status.success() && invalid.stdout.is_empty());
    Ok(())
}

#[test]
fn compares_declared_sensors_and_preserves_gaps() -> Result<()> {
    let paths = CapturePaths::new()?;
    save(&paths, "a", "lldp.pcap", false)?;
    save(&paths, "b", "linux-stp.pcap", false)?;
    let windows = json!([
        {"label":"one","sensor_id":"probe-1","clock":"utc","start_ms":0,"end_ms":100,"precision_ms":1,"uncertainty_ms":2},
        {"label":"two","sensor_id":"probe-2","clock":"utc","start_ms":110,"end_ms":200,"precision_ms":1,"uncertainty_ms":3}
    ]);
    fs::write(paths.path("times"), windows.to_string())?;
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_l2solver"))
            .current_dir(paths.path(""))
            .args([
                "aggregate",
                "--sensor",
                "one=a",
                "--sensor",
                "two=b",
                "--windows",
                "times",
            ])
            .output()
    };
    let result = run()?;
    assert!(result.status.success(), "{result:?}");
    let summary: Value = serde_json::from_slice(&result.stdout)?;
    assert_eq!(summary.pointer("/pairs/0/min_gap_ms"), Some(&json!(5)));
    assert_eq!(summary.pointer("/pairs/0/max_gap_ms"), Some(&json!(15)));
    assert_eq!(
        summary.pointer("/sensors/0/declared_window/sensor_id"),
        Some(&json!("probe-1"))
    );
    assert_eq!(
        summary.pointer("/sensors/1/protocol_frames/stp"),
        Some(&json!(1))
    );
    fs::write(
        paths.path("times"),
        windows.to_string().replace("probe-2", "probe-1"),
    )?;
    let invalid = run()?;
    assert!(!invalid.status.success() && invalid.stdout.is_empty());
    Ok(())
}

#[test]
fn aligns_history_and_counts_copies_on_request() -> Result<()> {
    let paths = CapturePaths::new()?;
    let mut metadata = history(&paths)?;
    let output = versioned(&paths, &metadata, "json")?;
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout)?;
    assert!(report.get("duplicate_accounting").is_none());
    assert_eq!(
        report.pointer("/timeline/0/labels"),
        Some(&json!(["first", "peer"]))
    );
    assert_eq!(report.pointer("/timeline/0/totals/frames"), Some(&json!(2)));
    assert_eq!(
        report.pointer("/health/west/complete_reports"),
        Some(&json!(1))
    );
    assert_eq!(
        report.pointer("/health/west/trend"),
        Some(&json!("regressed"))
    );
    assert_eq!(
        report.pointer("/sensors/1/digest_verified"),
        Some(&json!(true))
    );
    assert_eq!(
        report.pointer("/pairs/0/protocol_differences/stp"),
        Some(&json!(1))
    );
    assert_eq!(
        report.pointer("/pairs/0/analysis_agrees"),
        Some(&json!(false))
    );
    metadata
        .as_object_mut()
        .ok_or("metadata")?
        .insert("account_duplicates".into(), json!(true));
    let counted: Value = serde_json::from_slice(&versioned(&paths, &metadata, "json")?.stdout)?;
    assert_eq!(counted.get("totals"), report.get("totals"));
    assert_eq!(
        counted.pointer("/duplicate_accounting/duplicate_reports"),
        Some(&json!(1))
    );
    assert_eq!(
        counted.pointer("/duplicate_accounting/unique_totals/frames"),
        Some(&json!(2))
    );
    Ok(())
}

#[test]
fn rejects_conflicting_history_before_output() -> Result<()> {
    let paths = CapturePaths::new()?;
    let valid = history(&paths)?;
    for (pointer, value) in [
        ("/schema_version", json!(2)),
        ("/windows/0/expected_sha256", json!("0".repeat(64))),
        ("/windows/0/expected_sha256", json!(null)),
        ("/windows/1/start_ms", json!(99)),
        ("/windows/1/clock", json!("local")),
        ("/windows/2/label", json!("first")),
        ("/windows/2/sensor_id", json!("west")),
    ] {
        let mut invalid = valid.clone();
        *invalid.pointer_mut(pointer).ok_or("field")? = value;
        let output = versioned(&paths, &invalid, "json")?;
        assert_eq!(output.status.code(), Some(1), "{pointer}");
        assert_eq!(output.stdout, b"");
    }
    let mut invalid = valid;
    invalid
        .as_object_mut()
        .ok_or("object")?
        .insert("private-data".into(), json!(true));
    let output = versioned(&paths, &invalid, "html")?;
    assert_eq!(output.status.code(), Some(1));
    assert!(
        output.stdout.is_empty() && !String::from_utf8(output.stderr)?.contains("private-data")
    );
    Ok(())
}

#[test]
fn exports_history_and_discrepancies() -> Result<()> {
    let paths = CapturePaths::new()?;
    let mut metadata = history(&paths)?;
    metadata
        .as_object_mut()
        .ok_or("metadata")?
        .insert("account_duplicates".into(), json!(true));
    for format in ["html", "csv"] {
        let output = versioned(&paths, &metadata, format)?;
        assert_eq!(output.status.code(), Some(3));
        let text = String::from_utf8(output.stdout)?
            .to_lowercase()
            .replace(' ', "_");
        for field in [
            "regressed",
            "west",
            "utc",
            "duplicate_reports",
            "digest_verified",
            "frame_difference",
        ] {
            assert!(text.contains(field), "{format} missing {field}");
        }
        if format == "csv" {
            let columns = text.lines().next().ok_or("header")?.split(',').count();
            assert!(
                text.lines().all(|line| line.split(',').count() == columns),
                "{text}"
            );
        }
    }
    Ok(())
}

#[test]
fn trends_follow_declared_time_and_clock() -> Result<()> {
    let paths = CapturePaths::new()?;
    let mut metadata = history(&paths)?;
    *metadata.pointer_mut("/windows/2/clock").ok_or("clock")? = json!("local");
    *metadata.pointer_mut("/windows/1/start_ms").ok_or("start")? = json!(-100);
    *metadata.pointer_mut("/windows/1/end_ms").ok_or("end")? = json!(0);
    let result: Value = serde_json::from_slice(&versioned(&paths, &metadata, "json")?.stdout)?;
    assert_eq!(
        result.pointer("/health/west/trend"),
        Some(&json!("recovered"))
    );
    assert_eq!(
        result.pointer("/health/east/trend"),
        Some(&json!("insufficient_history"))
    );
    assert_eq!(
        result
            .get("timeline")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(3)
    );
    save(&paths, "b", "linux-stp.pcap", false)?;
    let stable: Value = serde_json::from_slice(&versioned(&paths, &metadata, "json")?.stdout)?;
    assert_eq!(stable.pointer("/health/west/trend"), Some(&json!("stable")));
    save(&paths, "b", "wifi-drift-radiotap.pcap", true)?;
    let mixed = versioned(&paths, &metadata, "json")?;
    assert_eq!(mixed.status.code(), Some(1));
    assert_eq!(mixed.stdout, b"");
    Ok(())
}
