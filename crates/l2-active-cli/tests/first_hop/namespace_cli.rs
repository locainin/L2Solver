#![cfg(target_os = "linux")]

use std::{
    error::Error,
    path::Path,
    process::{Command, Stdio},
};

mod assertions;

#[test]
fn vrrp_disclosure() -> Result<(), Box<dyn Error>> {
    if crate::namespace::child_mode("vrrp")? {
        return observe("vrrp", "VRRP", "01005e000012", "--vrid", "42", "valid.bin");
    }
    exercise_fixture("vrrp", "advertisements_delivered=true no_client_send=true")
}

#[test]
fn hsrp_disclosure() -> Result<(), Box<dyn Error>> {
    if crate::namespace::child_mode("hsrp")? {
        return observe(
            "hsrp",
            "HSRP",
            "01005e000002",
            "--group",
            "0",
            "advertisement.bin",
        );
    }
    exercise_fixture("hsrp", "messages_delivered=true no_client_send=true")
}

fn exercise_fixture(protocol: &str, expected: &str) -> Result<(), Box<dyn Error>> {
    let helper = crate::namespace::matching_helper()?;
    let parent_test = format!("first_hop::{protocol}_disclosure");
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
        "../l2-active/tests/first_hop/{protocol}/fixtures/veth.py"
    ));
    for raw in [false, true] {
        let output = Command::new("python3")
            .arg(&fixture)
            .arg("--")
            .arg(std::env::current_exe()?)
            .args(["--exact", &parent_test])
            .env("L2_ACTIVE_CLI_TEST_CHILD", protocol)
            .env("L2_TEST_INCLUDE_RAW", if raw { "1" } else { "0" })
            .env("L2_TEST_ACTIVE_HELPER", &helper)
            .output()?;
        assert!(
            output.status.success(),
            "{protocol} fixture failed; raw={raw}"
        );
        let stdout = String::from_utf8(output.stdout)?;
        assert!(
            stdout.contains(expected) && stdout.contains("cleanup_confirmed=true"),
            "missing private-network cleanup proof"
        );
    }
    Ok(())
}

fn observe(
    protocol: &str,
    prefix: &str,
    group: &str,
    filter: &str,
    value: &str,
    fixture: &str,
) -> Result<(), Box<dyn Error>> {
    let interface = std::env::var(format!("L2_TEST_{prefix}_INTERFACE"))?;
    let fixture_dir =
        std::env::var_os(format!("L2_TEST_{prefix}_FIXTURE")).ok_or("missing fixtures")?;
    let sync_dir =
        std::env::var_os(format!("L2_TEST_{prefix}_SYNC_DIR")).ok_or("missing sync directory")?;
    let helper = std::env::var_os("L2_TEST_ACTIVE_HELPER").ok_or("missing helper")?;
    let include_raw = std::env::var("L2_TEST_INCLUDE_RAW")? == "1";
    let index =
        std::fs::read_to_string(Path::new("/sys/class/net").join(&interface).join("ifindex"))?
            .trim()
            .parse::<u32>()?;
    let baseline = crate::namespace::memberships(index, group)?;
    let mut command = crate::namespace::command();
    command
        .args([
            protocol,
            "observe",
            "--interface",
            &interface,
            filter,
            value,
            "--timeout-ms",
            "2000",
            "--format",
            "json",
            "--helper",
        ])
        .arg(helper)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if include_raw {
        command.arg("--include-raw");
    }
    let mut child = command.spawn()?;
    if let Err(error) = crate::namespace::await_membership(&mut child, index, group, baseline) {
        let _ = child.kill();
        child.wait_with_output()?;
        return Err(error);
    }
    std::fs::write(Path::new(&sync_dir).join("ready"), "ready")?;
    let output = child.wait_with_output()?;
    assert_eq!(
        output.status.code(),
        Some(3),
        "unexpected observer exit status"
    );
    let stderr = String::from_utf8(output.stderr)?;
    assertions::assert_no_secrets(&stderr);
    let text = String::from_utf8(output.stdout)?;
    let report: serde_json::Value = serde_json::from_str(&text)?;
    let advertisement = assertions::advertisement(&report, protocol)?;
    assert_observer_report(&report);
    if include_raw {
        use std::fmt::Write as _;

        // The expected bytes must belong to the same claim that matched the selector
        let mut hex = String::new();
        for byte in std::fs::read(Path::new(&fixture_dir).join(fixture))? {
            write!(&mut hex, "{byte:02x}")?;
        }
        // A failing assertion must keep captured contents out of the release log
        assert!(
            advertisement
                .get("frame_hex")
                .and_then(serde_json::Value::as_str)
                == Some(hex.as_str()),
            "missing fixture bytes on the selected advertisement"
        );
    } else {
        assertions::assert_no_raw_frames(&report)?;
        assertions::assert_no_secrets(&text);
    }
    assert_eq!(
        crate::namespace::memberships(index, group)?,
        baseline,
        "multicast membership leaked"
    );
    Ok(())
}

fn assert_observer_report(report: &serde_json::Value) {
    assert_eq!(
        report.pointer("/cleanup/confirmed"),
        Some(&serde_json::Value::Bool(true))
    );
    assert_eq!(
        report
            .pointer("/scope/scope_validation")
            .and_then(serde_json::Value::as_str),
        Some("sampled")
    );
}
