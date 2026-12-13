//! Local diagnostics never require a capture interface or elevated privileges
use serde_json::{Value, json};
use std::{error::Error, process::Command};

#[test]
fn feature_inventory_matches_build() -> Result<(), Box<dyn Error>> {
    for args in [
        vec!["version", "--features", "--json"],
        vec!["doctor", "--json"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
            .args(args)
            .output()?;
        assert!(output.status.success(), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(
            report.get("version"),
            Some(&json!(env!("CARGO_PKG_VERSION")))
        );
        let features = report
            .get("features")
            .and_then(Value::as_array)
            .ok_or("feature list")?;
        assert_eq!(features.contains(&json!("live")), cfg!(feature = "live"));
        assert_eq!(
            features.contains(&json!("workbench")),
            cfg!(feature = "workbench")
        );
        assert_eq!(features.contains(&json!("tui")), cfg!(feature = "tui"));
    }
    Ok(())
}

#[test]
fn local_diagnostics_classify_runtime_without_opening_devices() -> Result<(), Box<dyn Error>> {
    let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .args(["doctor", "--json"])
        .output()?;
    assert!(output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout)?;
    for key in [
        "kernel",
        "terminal",
        "capture_helper",
        "capture_permission",
        "openssl",
        "proc_fd",
        "sysfs",
    ] {
        assert!(
            report.pointer(&format!("/runtime/{key}")).is_some(),
            "{key}"
        );
    }
    assert_eq!(report.pointer("/runtime/terminal"), Some(&json!(false)));
    Ok(())
}
