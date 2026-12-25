use std::{
    error::Error,
    ffi::OsStr,
    path::PathBuf,
    process::{Command, Output},
    sync::OnceLock,
};

/// Build the helper from the same workspace and return Cargo's artifact path
///
/// # Errors
/// Returns an error when Cargo fails or does not report the helper executable
pub fn build_helper(cargo: &OsStr) -> Result<PathBuf, Box<dyn Error>> {
    let output = Command::new(cargo)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "build",
            "--locked",
            "--jobs=1",
            "--package",
            "l2-active-linux",
            "--bin",
            "l2solver-active-helper",
            "--message-format=json",
        ])
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "building the matching active helper failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    // Cargo selects the configured target directory and supplies the actual path
    for line in output.stdout.split(|byte| *byte == b'\n') {
        if line.is_empty() {
            continue;
        }
        let message: serde_json::Value = serde_json::from_slice(line)?;
        if message.get("reason").and_then(serde_json::Value::as_str) == Some("compiler-artifact")
            && message
                .pointer("/target/name")
                .and_then(serde_json::Value::as_str)
                == Some("l2solver-active-helper")
            && let Some(path) = message
                .get("executable")
                .and_then(serde_json::Value::as_str)
        {
            return Ok(PathBuf::from(path));
        }
    }
    Err("Cargo did not report the active helper executable".into())
}

/// Use an explicit qualification helper or build the matching workspace helper
///
/// # Errors
/// Returns an error when building the helper fails
pub fn matching_helper() -> Result<PathBuf, Box<dyn Error>> {
    static BUILT_HELPER: OnceLock<Result<PathBuf, String>> = OnceLock::new();
    if let Some(path) = std::env::var_os("L2_TEST_ACTIVE_HELPER") {
        return Ok(PathBuf::from(path));
    }
    match BUILT_HELPER.get_or_init(|| {
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        build_helper(&cargo).map_err(|error| error.to_string())
    }) {
        Ok(path) => Ok(path.clone()),
        Err(error) => Err(error.clone().into()),
    }
}

/// Build the command selected by the test environment
#[must_use]
pub fn command() -> Command {
    let main = std::env::var_os("L2_TEST_MAIN_BINARY");
    let binary = main
        .clone()
        .or_else(|| std::env::var_os("L2_TEST_ACTIVE_BINARY"))
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_l2solver-active").into());
    let mut command = Command::new(binary);
    if main.is_some() || std::env::var_os("L2_TEST_ACTIVE_MAIN").is_some() {
        command.arg("active");
    }
    command
}

fn verify_owned_scope() -> Result<(), Box<dyn Error>> {
    let verifier =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/cli/fixtures/verify_namespace.py");
    let output = Command::new("python3").arg(verifier).output()?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned().into());
    }
    Ok(())
}

/// Run child mode only after the kernel scope and owned devices are proved
///
/// # Errors
/// Returns an error for an unexpected child mode or unproved namespace
pub fn child_mode(expected: &str) -> Result<bool, Box<dyn Error>> {
    let Some(actual) = std::env::var_os("L2_ACTIVE_CLI_TEST_CHILD") else {
        if std::env::var_os("L2_TEST_PARENT_NET_DEVICE").is_some()
            || std::env::var_os("L2_TEST_PARENT_NET_INODE").is_some()
        {
            return Err("missing private child mode".into());
        }
        return Ok(false);
    };
    if actual != expected {
        return Err("unexpected private child mode".into());
    }
    verify_owned_scope()?;
    Ok(true)
}

/// Check the command output and return its report
///
/// # Errors
/// Returns an error when the report is not valid JSON
///
/// # Panics
/// Panics when the command or report does not show a completed observation
pub fn completed(output: &Output, operation: &str) -> Result<serde_json::Value, Box<dyn Error>> {
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(
        report.get("operation").and_then(serde_json::Value::as_str),
        Some(operation)
    );
    assert_eq!(
        report.get("status").and_then(serde_json::Value::as_str),
        Some("observed")
    );
    assert_eq!(
        report.get("completion").and_then(serde_json::Value::as_str),
        Some("complete")
    );
    assert_eq!(
        report
            .pointer("/rx/capture_loss")
            .and_then(serde_json::Value::as_u64),
        Some(0)
    );
    assert_eq!(
        report
            .pointer("/cleanup/confirmed")
            .and_then(serde_json::Value::as_bool),
        Some(true)
    );
    Ok(report)
}

/// Check that one packet with the expected size was accepted
///
/// # Panics
/// Panics when the packet or byte totals differ
pub fn accepted(report: &serde_json::Value, bytes: u64) {
    assert_eq!(
        report
            .pointer("/tx/accepted_packets")
            .and_then(serde_json::Value::as_u64),
        Some(1)
    );
    assert_eq!(
        report
            .pointer("/tx/accepted_bytes")
            .and_then(serde_json::Value::as_u64),
        Some(bytes)
    );
}

/// Wait for the selected multicast membership to appear
///
/// # Errors
/// Returns an error if the child stops, the wait expires, or status or table lookup fails
pub fn await_membership(
    child: &mut std::process::Child,
    index: u32,
    group: &str,
    baseline: u32,
) -> Result<(), Box<dyn Error>> {
    use std::time::{Duration, Instant};

    let deadline = Instant::now() + Duration::from_millis(1500);
    while memberships(index, group)? <= baseline {
        if child.try_wait()?.is_some() || Instant::now() >= deadline {
            return Err("listener did not join the expected group".into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

/// Read the multicast membership count for an interface and group
///
/// # Errors
/// Returns an error when the kernel table cannot be read or parsed
pub fn memberships(index: u32, group: &str) -> Result<u32, Box<dyn Error>> {
    for line in std::fs::read_to_string("/proc/net/dev_mcast")?.lines() {
        let mut fields = line.split_whitespace();
        let Some(raw_index) = fields.next() else {
            continue;
        };
        let _name = fields.next();
        let users = fields.next();
        let _global = fields.next();
        let address = fields.next();
        if raw_index.parse::<u32>()? == index && address == Some(group) {
            return Ok(users.ok_or("missing multicast user count")?.parse()?);
        }
    }
    Ok(0)
}

/// Run an isolated Python veth fixture, assert success, and return stdout
///
/// # Errors
/// Returns an error when building the helper or running the fixture fails
///
/// # Panics
/// Panics when the fixture exits non-zero or omits a required marker
pub fn run_veth_fixture(
    fixture_rel: &str,
    mode: &str,
    test: &str,
    extra_env: &[(&str, &str)],
    markers: &[&str],
) -> Result<String, Box<dyn Error>> {
    let helper = matching_helper()?;
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(fixture_rel);
    let mut cmd = Command::new("python3");
    cmd.arg(fixture)
        .arg("--")
        .arg(std::env::current_exe()?)
        .args(["--exact", test])
        .env("L2_ACTIVE_CLI_TEST_CHILD", mode)
        .env("L2_TEST_ACTIVE_HELPER", helper);
    for (key, value) in extra_env {
        cmd.env(key, value);
    }
    let output = cmd.output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout)?;
    for marker in markers {
        assert!(
            stdout.contains(marker),
            "missing marker `{marker}` in stdout: {stdout}"
        );
    }
    Ok(stdout)
}

/// Run the active CLI inside a namespace child and return its parsed JSON report and raw stdout
///
/// # Errors
/// Returns an error when the helper env var is missing or the CLI output is not valid UTF-8/JSON
///
/// # Panics
/// Panics when the CLI exits with a non-zero status
pub fn run_cli_json(
    args: &[&str],
    timeout_ms: &str,
) -> Result<(serde_json::Value, String), Box<dyn Error>> {
    let helper = std::env::var_os("L2_TEST_ACTIVE_HELPER").ok_or("missing helper")?;
    let output = command()
        .args(args)
        .args(["--timeout-ms", timeout_ms, "--format", "json", "--helper"])
        .arg(helper)
        .output()?;
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let text = String::from_utf8(output.stdout)?;
    let report: serde_json::Value = serde_json::from_str(&text)?;
    Ok((report, text))
}

/// Specification for an isolated veth CLI integration test
pub struct CliCase<'a> {
    pub fixture: &'a str,
    pub mode: &'a str,
    pub test: &'a str,
    pub interface_env: &'a str,
    pub args: &'a str,
    pub timeout_ms: &'a str,
    pub operation: &'a str,
    pub status: &'a str,
    pub sends: u64,
    pub check_delivery_unconfirmed: bool,
    pub evidence_ptr: Option<&'a str>,
    pub extra_env: &'a [(&'a str, &'a str)],
    pub markers: &'a [&'a str],
}

/// Run a parent/child isolated veth CLI case and assert its JSON report contract
///
/// # Errors
/// Returns an error when the child environment or fixture execution fails
///
/// # Panics
/// Panics when the JSON report fails any contract assertion
pub fn run_cli_case(case: &CliCase<'_>) -> Result<(), Box<dyn Error>> {
    if child_mode(case.mode)? {
        let interface = std::env::var(case.interface_env)?;
        let mut full: Vec<&str> = case.args.split_whitespace().collect();
        full.extend(["--interface", interface.as_str()]);
        let (report, _) = run_cli_json(&full, case.timeout_ms)?;
        assert_eq!(crate::json_str(&report, "/operation")?, case.operation);
        assert_eq!(crate::json_str(&report, "/status")?, case.status);
        assert_eq!(crate::json_str(&report, "/completion")?, "complete");
        assert_eq!(
            crate::json_u64(&report, "/tx/accepted_packets")?,
            case.sends
        );
        if case.check_delivery_unconfirmed {
            assert!(!crate::json_bool(&report, "/tx/delivery_confirmed")?);
        }
        assert!(crate::json_bool(&report, "/cleanup/confirmed")?);
        if let Some(pointer) = case.evidence_ptr {
            let evidence = report.pointer(pointer).ok_or("missing peer evidence")?;
            assert!(
                evidence.as_u64().is_some_and(|value| value != 0)
                    || evidence.as_array().is_some_and(|items| !items.is_empty()),
                "assessment did not retain peer evidence at {pointer}: {report}"
            );
        }
        return Ok(());
    }
    run_veth_fixture(
        case.fixture,
        case.mode,
        case.test,
        case.extra_env,
        case.markers,
    )?;
    Ok(())
}

/// Encode bytes as lowercase hex for passing fixtures over environment variables
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut value = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        for nibble in [byte >> 4, byte & 0x0f] {
            value.push(char::from(if nibble < 10 {
                b'0' + nibble
            } else {
                b'a' + nibble - 10
            }));
        }
    }
    value
}
