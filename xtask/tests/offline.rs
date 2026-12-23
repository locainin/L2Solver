//! Check the actual custom harness, including Cargo's benchmark target selection

#![cfg(target_os = "linux")]

use std::{error::Error, process::Command};

#[test]
#[ignore = "builds the offline benchmark separately in the Linux release workflow"]
fn benchmark_discovery() -> Result<(), Box<dyn Error>> {
    let build = Command::new(env!("CARGO"))
        .args([
            "test",
            "-p",
            "l2-cli",
            "--bench",
            "offline",
            "--all-features",
            "--locked",
            "--no-run",
            "--message-format=json-render-diagnostics",
        ])
        .stderr(std::process::Stdio::inherit())
        .output()?;
    assert!(build.status.success());
    let mut executable = None;
    for line in String::from_utf8(build.stdout)?.lines() {
        let message: serde_json::Value = serde_json::from_str(line)?;
        if message
            .pointer("/target/name")
            .and_then(serde_json::Value::as_str)
            == Some("offline")
        {
            executable = message
                .get("executable")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
        }
    }
    let executable = executable.ok_or("Cargo did not build the offline benchmark")?;
    for (extra, expected) in [
        (None, "ethernet_lldp: benchmark\n"),
        (Some("--ignored"), ""),
    ] {
        // An accidental timed run during discovery must not stall the suite
        let result = Command::new("timeout")
            .arg("5s")
            .arg(&executable)
            .args(["--list", "--format", "terse"])
            .args(extra)
            .output()?;
        assert!(result.status.success(), "{result:?}");
        assert_eq!(String::from_utf8(result.stdout)?, expected);
    }
    Ok(())
}
