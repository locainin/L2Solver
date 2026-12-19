#[path = "../../../tests/fixtures/capture_paths.rs"]
mod capture_paths;
#[path = "../../../tests/fixtures/captures.rs"]
pub mod captures;

use capture_paths::CapturePaths;
use serde_json::{Value, json};
use std::{
    error::Error,
    fs,
    io::Write,
    process::{Command, Output},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn save(paths: &CapturePaths, name: &str, capture: &str, wifi: bool) -> Result<Value> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_l2solver"));
    if wifi {
        command.arg("wifi");
    }
    let output = command
        .arg("assess")
        .arg(paths.path(capture))
        .args(["--format", "json"])
        .output()?;
    assert!(matches!(output.status.code(), Some(0 | 3)), "{output:?}");
    fs::write(paths.path(name), &output.stdout)?;
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn aggregate(paths: &CapturePaths, sensors: &[&str]) -> Result<Output> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_l2solver"));
    command.current_dir(paths.path("")).arg("aggregate");
    for sensor in sensors {
        command.args(["--sensor", sensor]);
    }
    Ok(command.output()?)
}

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

fn versioned(paths: &CapturePaths, metadata: &Value, format: &str) -> Result<Output> {
    fs::write(paths.path("times"), metadata.to_string())?;
    Ok(Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .current_dir(paths.path(""))
        .args([
            "aggregate",
            "--sensor",
            "later=b",
            "--sensor",
            "first=a",
            "--sensor",
            "peer=c",
            "--windows",
            "times",
            "--format",
            format,
        ])
        .output()?)
}

fn history(paths: &CapturePaths) -> Result<Value> {
    use sha2::{Digest, Sha256};
    save(paths, "a", "lldp.pcap", false)?;
    let mut later = save(paths, "b", "linux-stp.pcap", false)?;
    *later.get_mut("analysis_complete").ok_or("completion")? = json!(false);
    fs::write(paths.path("b"), later.to_string())?;
    fs::copy(paths.path("a"), paths.path("c"))?;
    let digest = format!("{:x}", Sha256::digest(fs::read(paths.path("a"))?));
    Ok(json!({"schema_version":1,"windows":[
        {"label":"first","sensor_id":"west","clock":"utc","start_ms":0,"end_ms":100,"uncertainty_ms":0,"expected_sha256":digest},
        {"label":"later","sensor_id":"west","clock":"utc","start_ms":100,"end_ms":200,"uncertainty_ms":0},
        {"label":"peer","sensor_id":"east","clock":"utc","start_ms":0,"end_ms":100,"uncertainty_ms":0}
    ]}))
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

fn check_report(paths: &CapturePaths, report: &Value, valid: bool) -> Result<()> {
    fs::write(paths.path("b"), serde_json::to_vec(report)?)?;
    let validate = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .arg("report-validate")
        .arg(paths.path("b"))
        .output()?;
    let combined = aggregate(paths, &["one=a", "two=b"])?;
    let partial = report.get("analysis_complete") == Some(&json!(false));
    for (output, success) in [(validate, 0), (combined, if partial { 3 } else { 0 })] {
        assert_eq!(
            output.status.code(),
            Some(if valid { success } else { 1 }),
            "{output:?}"
        );
        assert_eq!(output.stdout.is_empty(), !valid);
    }
    Ok(())
}

#[test]
fn forensic_counts() -> Result<()> {
    let paths = CapturePaths::new()?;
    let mut input = save(&paths, "a", "lldp.pcap", false)?;
    assert_eq!(input.pointer("/quality/frames"), Some(&json!(1)));
    for (complete, seen, parsed, candidates, messages, valid) in [
        (true, 1, 1, 1, 1, true),
        (true, 2, 2, 0, 0, false),
        (false, 2, 2, 0, 0, false),
        (false, 0, 1, 0, 0, false),
        (false, 1, 0, 1, 0, false),
        (false, 1, 1, 0, 1, false),
        (false, 1, 0, 0, 0, true),
        (false, 1, 1, 1, 0, true),
    ] {
        *input.get_mut("analysis_complete").ok_or("completion")? = json!(complete);
        *input.get_mut("forensics").ok_or("forensics")? = json!({
            "ip_frames_seen": seen, "ip_frames_parsed": parsed,
            "dns_candidates_seen": candidates, "dns_messages_parsed": messages
        });
        check_report(&paths, &input, valid)?;
    }
    Ok(())
}

#[test]
fn partial_wired_counts() -> Result<()> {
    let paths = CapturePaths::new()?;
    let mut input = save(&paths, "a", "lldp.pcap", false)?;
    *input.get_mut("analysis_complete").ok_or("completion")? = json!(false);
    *input.pointer_mut("/quality/dropped").ok_or("drops")? = json!(u64::MAX);
    *input
        .pointer_mut("/quality/unsupported_link_types")
        .ok_or("link")? = json!(1);
    *input.pointer_mut("/quality/truncated").ok_or("truncated")? = json!(1);
    // A single frame can be both truncated and on an unsupported link
    check_report(&paths, &input, true)?;
    *input.pointer_mut("/quality/truncated").ok_or("truncated")? = json!(2);
    check_report(&paths, &input, false)?;
    *input.pointer_mut("/quality/truncated").ok_or("truncated")? = json!(0);
    let mut invalid = input.clone();
    *invalid.pointer_mut("/quality/invalid").ok_or("invalid")? = json!(1);
    check_report(&paths, &invalid, false)?;
    *input
        .pointer_mut("/forensics/ip_frames_seen")
        .ok_or("seen")? = json!(1);
    check_report(&paths, &input, false)?;

    // Decode errors can overlap IP observations but not other decode outcomes
    *input
        .pointer_mut("/quality/unsupported_link_types")
        .ok_or("link")? = json!(0);
    *input.pointer_mut("/quality/malformed").ok_or("malformed")? = json!(1);
    check_report(&paths, &input, true)?;
    *input.pointer_mut("/quality/invalid").ok_or("invalid")? = json!(1);
    check_report(&paths, &input, false)
}

#[test]
fn partial_wifi_counts() -> Result<()> {
    let paths = CapturePaths::new()?;
    save(&paths, "a", "lldp.pcap", false)?;
    let mut input = save(&paths, "b", "wifi-drift-radiotap.pcap", true)?;
    let summary = input.get_mut("summary").ok_or("summary")?;
    *summary.get_mut("frames").ok_or("frames")? = json!(1);
    *summary.get_mut("truncated").ok_or("truncated")? = json!(1);
    *summary.get_mut("unsupported_link").ok_or("link")? = json!(1);
    check_report(&paths, &input, true)?;
    *input.pointer_mut("/summary/truncated").ok_or("truncated")? = json!(2);
    check_report(&paths, &input, false)?;
    *input.pointer_mut("/summary/truncated").ok_or("truncated")? = json!(0);
    *input.pointer_mut("/summary/protected").ok_or("protected")? = json!(1);
    check_report(&paths, &input, false)?;
    // Existing reports can omit the protected frame count
    input
        .get_mut("summary")
        .and_then(Value::as_object_mut)
        .ok_or("summary")?
        .remove("protected");
    check_report(&paths, &input, true)
}

#[test]
fn wired_inventory_counts() -> Result<()> {
    let paths = CapturePaths::new()?;
    let mut input = save(&paths, "a", "lldp.pcap", false)?;
    let check = |report: &Value, valid: bool| check_report(&paths, report, valid);
    // LLDP is stored in the neighbor inventory, so include a protocol row for count checks
    let observation = json!({"protocol":"eapol","frames":1,"packet":1,"status":"observed"});
    *input
        .pointer_mut("/interfaces/0/protocols")
        .ok_or("protocols")? = json!([observation]);
    for (pointer, value) in [
        ("/quality/frames", json!(1000)),
        ("/interfaces/0/protocols", json!([observation, observation])),
        ("/interfaces/0/stp_frames", json!(12)),
        ("/interfaces/0/protocols/0/frames", json!(2)),
        ("/interfaces", json!([])),
    ] {
        let mut invalid = input.clone();
        *invalid.pointer_mut(pointer).ok_or(pointer)? = value;
        check(&invalid, false)?;
    }
    let mut second = input.pointer("/interfaces/0").ok_or("interface")?.clone();
    *second.get_mut("index").ok_or("index")? = json!(1);
    *second.get_mut("stp_frames").ok_or("stp")? = json!(1);
    input
        .get_mut("interfaces")
        .and_then(Value::as_array_mut)
        .ok_or("interfaces")?
        .push(second);
    *input.pointer_mut("/quality/frames").ok_or("frames")? = json!(2);
    check(&input, true)?;
    *input.pointer_mut("/interfaces/1/frames").ok_or("frames")? = json!(u64::MAX);
    check(&input, false)?;
    input.as_object_mut().ok_or("report")?.remove("interfaces");
    check(&input, true)
}
