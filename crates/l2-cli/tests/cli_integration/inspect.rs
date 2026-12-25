use std::{
    error::Error,
    process::{Command, Stdio},
};

#[test]
fn escapes_terminal_control_bytes() -> Result<(), Box<dyn std::error::Error>> {
    let fixtures = crate::capture_paths::CapturePaths::new()?;
    let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .arg("inspect")
        .arg(fixtures.path("lldp.pcap"))
        .output()?;
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout)?;
    assert!(text.contains(&format!(
        "Capture: {}",
        fixtures.path("lldp.pcap").display().to_string().escape_debug()
    )));
    assert!(text.contains("LLDP Valid"));
    assert!(text.contains("core\\x1b\\x07"));
    assert!(!text.contains('\u{1b}'));
    assert!(text.contains("frames=1 malformed=0 invalid=0 unsupported=0 truncated=0"));
    assert!(text.contains("Capture inspection: complete"));
    Ok(())
}

#[test]
fn rejects_malformed_pcapng_shows_help() -> Result<(), Box<dyn std::error::Error>> {
    let fixtures = crate::capture_paths::CapturePaths::new()?;
    let unsupported = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .arg("inspect")
        .arg(fixtures.path("unsupported.pcapng"))
        .output()?;
    assert!(!unsupported.status.success());
    let missing = Command::new(env!("CARGO_BIN_EXE_l2solver")).output()?;
    assert!(missing.status.success());
    let help = String::from_utf8(missing.stdout)?;
    assert!(help.contains("Usage:"));
    assert!(help.contains("Network forensics"));
    assert_eq!(
        help.contains("and artifact recovery"),
        cfg!(feature = "workbench")
    );
    for command in ["survey", "baseline"] {
        assert!(crate::help_support::render_help(&[command, "--help"])?.contains("Usage:"));
    }
    Ok(())
}

#[test]
fn malformed_capture_names_input() -> Result<(), Box<dyn std::error::Error>> {
    let fixtures = crate::capture_paths::CapturePaths::new()?;
    let path = fixtures.path("unsupported.pcapng");
    let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .args(["capture", "inspect"])
        .arg(&path)
        .output()?;
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr)?;
    let path = path.display().to_string().escape_debug().to_string();
    assert!(stderr.contains(&path), "{stderr}");
    assert_eq!(stderr.matches(path.as_str()).count(), 1, "{stderr}");
    Ok(())
}

#[test]
fn reports_malformed_frame_and_fails() -> Result<(), Box<dyn std::error::Error>> {
    let fixtures = crate::capture_paths::CapturePaths::new()?;
    let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .arg("inspect")
        .arg(fixtures.path("short.pcap"))
        .output()?;
    assert_eq!(output.status.code(), Some(3));
    let text = String::from_utf8(output.stdout)?;
    assert!(text.contains("frames=1 malformed=1"));
    assert!(text.contains("Capture inspection: incomplete"));
    Ok(())
}

#[test]
fn reports_unsupported_stp_and_fails() -> Result<(), Box<dyn std::error::Error>> {
    let mut capture = crate::captures::LINUX_STP.to_vec();
    *capture
        .get_mut(24 + 16 + 19)
        .ok_or("missing STP version byte")? = 3;
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("unsupported-stp.pcap");
    std::fs::write(&path, capture)?;

    let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .arg("inspect")
        .arg(&path)
        .output()?;
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8(output.stdout)?.contains("unsupported=1"));
    Ok(())
}

#[test]
fn unknown_ethertype_remains_observable() -> Result<(), Box<dyn Error>> {
    let mut capture = crate::captures::LLDP.to_vec();
    capture
        .get_mut(52..54)
        .ok_or("missing EtherType")?
        .copy_from_slice(&[0x88, 0xb5]);
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("unknown.pcap");
    std::fs::write(&path, capture)?;

    for mode in ["inspect", "json", "observe"] {
        let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
            .arg(mode)
            .arg(&path)
            .output()?;
        assert!(
            output.status.success(),
            "{mode} rejected an unknown EtherType"
        );
        let text = String::from_utf8(output.stdout)?;
        assert!(!text.contains("unsupported=1"));
        assert!(!text.contains("unsupported_stp=1"));
    }
    Ok(())
}

#[test]
fn unknown_command_extra_arguments_rejected() -> Result<(), Box<dyn std::error::Error>> {
    for args in [
        &["unknown", "lldp.pcap"][..],
        &["inspect", "lldp.pcap", "extra"],
    ] {
        let error = crate::help_support::parse_usage_error(args)?.to_string();
        assert!(error.contains("--help"), "{args:?}: {error}");
    }
    Ok(())
}

#[cfg(not(feature = "live"))]
#[test]
fn explains_disabled_live_commands() -> Result<(), Box<dyn std::error::Error>> {
    for arguments in [
        vec!["interfaces"],
        vec!["listen", "eth0", "1"],
        vec!["record", "eth0", "1", "evidence.pcapng"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
            .args(arguments)
            .output()?;
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8(output.stderr)?.contains("--features live"));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn closed_pipe_success_requested_line() -> Result<(), Box<dyn Error>> {
    let source = crate::captures::LLDP;
    let header = source.get(..24).ok_or("missing PCAP header")?;
    let record = source.get(24..).ok_or("missing PCAP record")?;
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("large.pcap");
    let mut capture = Vec::with_capacity(header.len() + record.len() * 10_000);
    capture.extend_from_slice(header);
    for _ in 0..10_000 {
        capture.extend_from_slice(record);
    }
    std::fs::write(&path, capture)?;

    for mode in ["inspect", "json"] {
        let mut producer = Command::new(env!("CARGO_BIN_EXE_l2solver"))
            .arg(mode)
            .arg(&path)
            .stdout(Stdio::piped())
            .spawn()?;
        let producer_output = producer.stdout.take().ok_or("missing producer stdout")?;
        let consumer = Command::new("head")
            .args(["-n", "1"])
            .stdin(producer_output)
            .stdout(Stdio::null())
            .spawn()?
            .wait()?;
        assert!(consumer.success());
        assert!(
            producer.wait()?.success(),
            "{mode} treated BrokenPipe as failure"
        );
    }
    Ok(())
}
