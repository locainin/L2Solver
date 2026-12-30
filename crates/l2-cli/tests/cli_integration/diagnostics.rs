//! Local diagnostics never require a capture interface or elevated privileges
use serde_json::{Value, json};
use std::{error::Error, process::Command};

#[test]
fn version_identifies_executable_bytes() -> Result<(), Box<dyn Error>> {
    use sha2::{Digest, Sha256};
    use std::io::Read;

    let binary = env!("CARGO_BIN_EXE_l2solver");
    let mut file = std::fs::File::open(binary)?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 8192];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hash.update(buffer.get(..read).ok_or("invalid read size")?);
    }
    let expected = l2_core::hex::encode_hex(&hash.finalize());
    for arg in ["--version", "version"] {
        let output = Command::new(binary).arg(arg).output()?;
        assert!(output.status.success());
        assert!(String::from_utf8(output.stdout)?.contains(&expected));
    }
    let output = Command::new(binary).args(["version", "--json"]).output()?;
    assert!(output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report.get("executable_sha256"), Some(&json!(expected)));
    Ok(())
}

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

#[cfg(target_os = "linux")]
#[test]
fn doctor_checks_executability_and_keeps_environment_private() -> Result<(), Box<dyn Error>> {
    use std::{fs, os::unix::fs::PermissionsExt};
    let dir = tempfile::tempdir()?;
    let tool = dir.path().join("openssl");
    fs::write(&tool, b"")?;
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o600))?;
    let mut command = Command::new(env!("CARGO_BIN_EXE_l2solver"));
    command
        .args(["doctor", "--json"])
        .env("PATH", dir.path())
        .env("TERM", "private-terminal")
        .env("NO_COLOR", "private-value");
    let output = command.output()?;
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout)?;
    assert!(!text.contains("private-"));
    assert!(!text.contains(dir.path().to_str().ok_or("path")?));
    let report: Value = serde_json::from_str(&text)?;
    assert_eq!(report.pointer("/runtime/openssl"), Some(&json!(false)));
    assert_eq!(
        report.pointer("/runtime/dependencies/openssl"),
        Some(&json!("not_executable"))
    );
    assert_eq!(
        report.pointer("/runtime/dependencies/tshark"),
        Some(&json!("missing"))
    );
    assert_eq!(
        report.pointer("/runtime/terminal_mode"),
        Some(&json!("redirected"))
    );
    assert_eq!(
        report.pointer("/runtime/color_disabled"),
        Some(&json!(true))
    );
    assert!(
        report
            .pointer("/runtime/packet_socket_support")
            .and_then(Value::as_str)
            .is_some()
    );
    if !cfg!(feature = "live") {
        assert_eq!(
            report.pointer("/runtime/capture_permission"),
            Some(&json!("disabled"))
        );
    }
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o700))?;
    let report: Value = serde_json::from_slice(&command.output()?.stdout)?;
    assert_eq!(report.pointer("/runtime/openssl"), Some(&json!(true)));
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "live"))]
#[test]
fn doctor_checks_helper_without_launching_it() -> Result<(), Box<dyn Error>> {
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
        path::Path,
    };
    // A parallel process launch can inherit a copy's write handle and block exec
    // Keep the fixture on the build filesystem so it can link the executable directly
    let binary = Path::new(env!("CARGO_BIN_EXE_l2solver"));
    let dir = tempfile::tempdir_in(binary.parent().ok_or("missing CLI build directory")?)?;
    let cli = dir.path().join("l2solver");
    fs::hard_link(binary, &cli)?;
    let helper = dir.path().join("l2-capture-helper");
    let check = |expected: &str| -> Result<(), Box<dyn Error>> {
        let output = Command::new(&cli).args(["doctor", "--json"]).output()?;
        assert!(output.status.success());
        let report: Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(
            report.pointer("/runtime/capture_helper"),
            Some(&json!(expected))
        );
        assert_eq!(
            report.pointer("/runtime/capture_permission"),
            Some(&json!(if expected == "present" {
                "requires_authorized_helper"
            } else {
                "unavailable"
            }))
        );
        Ok(())
    };
    check("missing")?;
    symlink(&cli, &helper)?;
    check("invalid")?;
    fs::remove_file(&helper)?;
    fs::write(&helper, b"")?;
    for (mode, status) in [
        (0o600, "not_executable"),
        (0o777, "untrusted"),
        (0o4755, "untrusted"),
        (0o700, "present"),
    ] {
        fs::set_permissions(&helper, fs::Permissions::from_mode(mode))?;
        check(status)?;
    }
    Ok(())
}

#[test]
fn incomplete_tool_search_is_not_reported_as_missing() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let long_path = std::env::join_paths(std::iter::repeat_n(dir.path(), 65))?;
    for (path, expected) in [(None, "path_unset"), (Some(long_path), "search_limit")] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_l2solver"));
        command.env_remove("PATH");
        if let Some(path) = path {
            command.env("PATH", path);
        }
        let output = command.args(["doctor", "--json"]).output()?;
        assert!(output.status.success());
        let report: Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(
            report.pointer("/runtime/dependencies/r2"),
            Some(&json!(expected))
        );
    }
    Ok(())
}
