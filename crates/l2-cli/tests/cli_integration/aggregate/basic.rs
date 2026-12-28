use super::support::{Result, aggregate, save};
use crate::capture_paths::CapturePaths;
use serde_json::{Value, json};
use std::{fs, io::Write, process::Command};

#[test]
fn mixed_reports_retain_provenance() -> Result<()> {
    let paths = CapturePaths::new()?;
    let wired = save(&paths, "private.json", "lldp.pcap", false)?;
    let wifi = save(&paths, "radio.json", "wifi-drift-radiotap.pcap", true)?;
    let output = aggregate(&paths, &["west=private.json", "east=radio.json"])?;
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let text = String::from_utf8(output.stdout)?;
    assert!(
        !text.contains("CorpWiFi") && !text.contains("private.json") && !text.contains("bssid")
    );
    let report: Value = serde_json::from_str(&text)?;
    assert_eq!(report.pointer("/analysis_complete"), Some(&json!(false)));
    assert_eq!(report.pointer("/sensors/0/label"), Some(&json!("west")));
    assert_eq!(report.pointer("/sensors/0/kind"), Some(&json!("wired")));
    assert_eq!(report.pointer("/sensors/1/label"), Some(&json!("east")));
    assert_eq!(report.pointer("/sensors/1/kind"), Some(&json!("wifi")));
    assert_eq!(
        report.pointer("/sensors/1/acquisition_quality/status"),
        Some(&json!("unverified"))
    );
    let frames = wired
        .pointer("/quality/frames")
        .and_then(Value::as_u64)
        .ok_or("wired")?
        + wifi
            .pointer("/summary/frames")
            .and_then(Value::as_u64)
            .ok_or("wifi")?;
    assert_eq!(report.pointer("/totals/frames"), Some(&json!(frames)));
    let findings = wired
        .get("findings")
        .and_then(Value::as_array)
        .ok_or("wired")?
        .len()
        + wifi
            .pointer("/assessment/findings")
            .and_then(Value::as_array)
            .ok_or("wifi")?
            .len();
    assert_eq!(report.pointer("/totals/findings"), Some(&json!(findings)));
    Ok(())
}

#[test]
fn complete_reports_succeed() -> Result<()> {
    let paths = CapturePaths::new()?;
    save(&paths, "a", "lldp.pcap", false)?;
    save(&paths, "b=c", "linux-stp.pcap", false)?;
    let output = aggregate(&paths, &["one=a", "two=b=c"])?;
    assert!(output.status.success(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report.get("analysis_complete"), Some(&json!(true)));
    Ok(())
}

#[test]
fn rejects_invalid_sources() -> Result<()> {
    let paths = CapturePaths::new()?;
    save(&paths, "a", "lldp.pcap", false)?;
    save(&paths, "b", "linux-stp.pcap", false)?;
    for sensors in [
        &["one=a"][..],
        &["one=a", "one=b"],
        &["one=a", "two=./a"],
        &["bad label=a", "two=b"],
        &["one=a", "two="],
        &["one=a", "two"],
        &["one=a", "two=."],
    ] {
        let output = aggregate(&paths, sensors)?;
        assert!(
            !output.status.success() && output.stdout.is_empty(),
            "{sensors:?}"
        );
    }
    Ok(())
}

#[test]
fn invalid_report_never_writes_partial_json() -> Result<()> {
    let paths = CapturePaths::new()?;
    let original = save(&paths, "a", "lldp.pcap", false)?;
    for (pointer, value) in [
        ("/quality/frames", json!(u64::MAX)),
        ("/quality/dropped", json!(1)),
        ("/acquisition_quality/status", json!("sensitive")),
        ("/findings", json!([null])),
        ("/exposures", json!([{"check_id":"","severity":"warning"}])),
        ("/exposures", json!([{"check_id":null,"severity":null}])),
        ("/schema_version", json!(0)),
    ] {
        let mut invalid = original.clone();
        *invalid.pointer_mut(pointer).ok_or("missing field")? = value;
        fs::write(paths.path("b"), serde_json::to_vec(&invalid)?)?;
        let output = aggregate(&paths, &["one=a", "two=b"])?;
        assert_eq!(output.status.code(), Some(1), "{pointer}");
        assert!(
            output.stdout.is_empty() && !String::from_utf8(output.stderr)?.contains("sensitive")
        );
    }
    Ok(())
}

#[test]
fn enforces_sensor_bounds() -> Result<()> {
    let paths = CapturePaths::new()?;
    save(&paths, "original", "lldp.pcap", false)?;
    let mut sensors = Vec::new();
    for index in 0..17 {
        let name = index.to_string();
        fs::copy(paths.path("original"), paths.path(&name))?;
        sensors.push(format!("sensor{index}={name}"));
    }
    let args: Vec<_> = sensors.iter().map(String::as_str).collect();
    assert!(
        aggregate(&paths, args.first_chunk::<16>().ok_or("missing sensors")?)?
            .status
            .success()
    );
    let output = aggregate(&paths, &args)?;
    assert!(!output.status.success() && output.stdout.is_empty());
    Ok(())
}

#[test]
fn mixed_report_sizes_keep_exact_bytes_and_order() -> Result<()> {
    use sha2::{Digest, Sha256};

    let paths = CapturePaths::new()?;
    let mut report = save(&paths, "small", "lldp.pcap", false)?;
    report
        .as_object_mut()
        .ok_or("missing report")?
        .insert("ignored".to_owned(), Value::String("x".repeat(1024 * 1024)));
    let large = serde_json::to_vec(&report)?;
    fs::write(paths.path("large"), &large)?;
    let small = fs::read(paths.path("small"))?;
    // Return to the parallel path with different bytes after a small report
    let mut last = large.clone();
    last.push(b' ');
    fs::write(paths.path("last"), &last)?;
    let sensors = ["first=large", "second=small", "third=last"];
    let output = aggregate(&paths, &sensors)?;
    assert!(output.status.success(), "{output:?}");
    let result: Value = serde_json::from_slice(&output.stdout)?;
    for (index, (label, bytes)) in [("first", &large), ("second", &small), ("third", &last)]
        .into_iter()
        .enumerate()
    {
        let row = result
            .pointer(&format!("/sensors/{index}"))
            .ok_or("sensor missing")?;
        assert_eq!(row.get("label"), Some(&json!(label)));
        let digest = l2_core::hex::encode_hex(&Sha256::digest(bytes));
        assert_eq!(row.get("sha256"), Some(&json!(digest)));
    }

    // A bad suffix must fail before the next sensor is opened or any output is published
    fs::OpenOptions::new()
        .append(true)
        .open(paths.path("large"))?
        .write_all(b"!")?;
    let invalid = aggregate(&paths, &["first=last", "second=large", "third=missing"])?;
    assert_eq!(invalid.status.code(), Some(1));
    assert_eq!(invalid.stdout, b"");
    assert!(
        String::from_utf8(invalid.stderr)?
            .contains("invalid or oversized sensor report for second")
    );
    Ok(())
}

#[test]
fn rejects_oversized_json() -> Result<()> {
    let paths = CapturePaths::new()?;
    save(&paths, "a", "lldp.pcap", false)?;
    let mut file = fs::File::create(paths.path("b"))?;

    file.write_all(&fs::read(paths.path("a"))?)?;
    // Whitespace padding keeps the document syntactically valid beyond the byte ceiling
    let padding = vec![b' '; 1024 * 1024];
    for _ in 0..32 {
        file.write_all(&padding)?;
    }
    let output = aggregate(&paths, &["one=a", "two=b"])?;
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"");
    Ok(())
}

#[test]
fn rejects_contradictory_wifi_quality() -> Result<()> {
    let paths = CapturePaths::new()?;
    save(&paths, "a", "lldp.pcap", false)?;
    let mut wifi = save(&paths, "b", "wifi-drift-radiotap.pcap", true)?;
    *wifi
        .get_mut("analysis_complete")
        .ok_or("missing completion")? = json!(true);
    *wifi
        .pointer_mut("/summary/truncated")
        .ok_or("missing truncated")? = json!(1);
    fs::write(paths.path("b"), serde_json::to_vec(&wifi)?)?;
    let output = aggregate(&paths, &["one=a", "two=b"])?;
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"");
    Ok(())
}

#[test]
fn publishes_incomplete_once() -> Result<()> {
    let paths = CapturePaths::new()?;
    save(&paths, "a", "lldp.pcap", false)?;
    save(&paths, "b", "wifi-drift-radiotap.pcap", true)?;
    let mut command = Command::new(env!("CARGO_BIN_EXE_l2solver"));
    command.current_dir(paths.path("")).args([
        "aggregate",
        "--sensor",
        "one=a",
        "--sensor",
        "two=b",
        "--output",
        "result",
    ]);
    let first = command.output()?;
    assert_eq!(first.status.code(), Some(3), "{first:?}");
    assert_eq!(first.stdout, b"");
    let original = fs::read(paths.path("result"))?;
    let report: Value = serde_json::from_slice(&original)?;
    assert_eq!(report.get("analysis_complete"), Some(&json!(false)));
    let second = command.output()?;
    assert_eq!(second.status.code(), Some(1), "{second:?}");
    assert_eq!(fs::read(paths.path("result"))?, original);
    Ok(())
}

#[test]
fn validate_assessment_without_echoing_evidence() -> Result<()> {
    let paths = CapturePaths::new()?;
    save(&paths, "radio.json", "wifi-drift-radiotap.pcap", true)?;
    let validate = || {
        Command::new(env!("CARGO_BIN_EXE_l2solver"))
            .arg("report-validate")
            .arg(paths.path("radio.json"))
            .output()
    };
    let valid = validate()?;
    assert!(valid.status.success(), "{valid:?}");
    let result: Value = serde_json::from_slice(&valid.stdout)?;
    assert_eq!(result.get("kind"), Some(&json!("wifi")));
    assert!(!String::from_utf8(valid.stdout)?.contains("CorpWiFi"));
    fs::write(paths.path("radio.json"), br#"{"analysis_complete":true}"#)?;
    let invalid = validate()?;
    assert!(!invalid.status.success() && invalid.stdout.is_empty());
    Ok(())
}

#[test]
fn summary_round_trips_without_packet_detail() -> Result<()> {
    let paths = CapturePaths::new()?;
    let full = save(&paths, "a", "lldp.pcap", false)?;
    let mut command = Command::new(env!("CARGO_BIN_EXE_l2solver"));
    command
        .arg("assess")
        .arg(paths.path("lldp.pcap"))
        .args(["--format", "json", "--summary-only"]);
    let output = command.output()?;
    assert!(output.status.success(), "{output:?}");
    let saved = command
        .arg("--output")
        .arg(paths.path("summary"))
        .output()?;
    assert!(
        saved.status.success() && saved.stdout.is_empty(),
        "{saved:?}"
    );
    assert_eq!(fs::read(paths.path("summary"))?, output.stdout);
    let mut summary: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(summary.get("schema_version"), Some(&json!(9)));
    assert_eq!(summary.get("report_kind"), Some(&json!("wired_summary")));
    assert!(
        summary
            .get("omitted")
            .and_then(Value::as_array)
            .is_some_and(|list| !list.is_empty())
    );
    for key in [
        "quality",
        "analysis_complete",
        "resource_limits",
        "acquisition_quality",
    ] {
        assert_eq!(summary.get(key), full.get(key), "{key}");
    }
    for key in [
        "/evidence",
        "/interfaces/0/neighbors",
        "/interfaces/0/macs",
        "/findings/0/evidence_packets",
        "/forensics/communications",
        "/interfaces/0/protocols/0/packet",
        "/policy",
        "/evidence_refs",
        "/coverage",
    ] {
        assert!(summary.pointer(key).is_none(), "{key}");
    }
    super::support::check_report(&paths, &summary, true)?;
    let result = aggregate(&paths, &["left=a", "right=b"])?;
    let combined: Value = serde_json::from_slice(&result.stdout)?;
    for field in ["frames", "findings", "exposures", "protocol_frames"] {
        let first = combined
            .pointer(&format!("/sensors/0/{field}"))
            .ok_or(field)?;
        assert_eq!(
            Some(first),
            combined.pointer(&format!("/sensors/1/{field}"))
        );
    }
    let omitted = summary.get_mut("omitted").ok_or("omitted")?.take();
    super::support::check_report(&paths, &summary, false)?;
    *summary.get_mut("omitted").ok_or("omitted")? = omitted;
    *summary.get_mut("report_kind").ok_or("kind")? = json!("unknown");
    super::support::check_report(&paths, &summary, false)?;
    *summary.get_mut("schema_version").ok_or("schema")? = json!(8);
    super::support::check_report(&paths, &summary, false)?;
    Ok(())
}

#[test]
fn summary_requires_json_without_display_options() -> Result<()> {
    let paths = CapturePaths::new()?;
    for args in [
        &[][..],
        &["--format", "html"],
        &["--format", "json", "--evidence"],
        &["--format", "json", "-v"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
            .arg("assess")
            .arg(paths.path("lldp.pcap"))
            .arg("--summary-only")
            .args(args)
            .output()?;
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert_eq!(output.stdout, b"");
    }
    Ok(())
}
