use crate::capture_paths::CapturePaths;
use serde_json::{Value, json};
use std::{
    error::Error,
    fs,
    process::{Command, Output},
};

pub(super) type Result<T> = std::result::Result<T, Box<dyn Error>>;

pub(super) fn save(paths: &CapturePaths, name: &str, capture: &str, wifi: bool) -> Result<Value> {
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

pub(super) fn aggregate(paths: &CapturePaths, sensors: &[&str]) -> Result<Output> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_l2solver"));
    command.current_dir(paths.path("")).arg("aggregate");
    for sensor in sensors {
        command.args(["--sensor", sensor]);
    }
    Ok(command.output()?)
}

pub(super) fn versioned(paths: &CapturePaths, metadata: &Value, format: &str) -> Result<Output> {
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

pub(super) fn history(paths: &CapturePaths) -> Result<Value> {
    use sha2::{Digest, Sha256};
    save(paths, "a", "lldp.pcap", false)?;
    let mut later = save(paths, "b", "linux-stp.pcap", false)?;
    *later.get_mut("analysis_complete").ok_or("completion")? = json!(false);
    fs::write(paths.path("b"), later.to_string())?;
    fs::copy(paths.path("a"), paths.path("c"))?;
    let digest = l2_core::hex::encode_hex(&Sha256::digest(fs::read(paths.path("a"))?));
    Ok(json!({"schema_version":1,"windows":[
        {"label":"first","sensor_id":"west","clock":"utc","start_ms":0,"end_ms":100,"uncertainty_ms":0,"expected_sha256":digest},
        {"label":"later","sensor_id":"west","clock":"utc","start_ms":100,"end_ms":200,"uncertainty_ms":0},
        {"label":"peer","sensor_id":"east","clock":"utc","start_ms":0,"end_ms":100,"uncertainty_ms":0}
    ]}))
}

pub(super) fn check_report(paths: &CapturePaths, report: &Value, valid: bool) -> Result<()> {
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
