#[path = "../../../tests/fixtures/capture_paths.rs"]
mod capture_paths;
#[path = "../../../tests/fixtures/captures.rs"]
pub mod captures;

use std::process::{Command, Stdio};

#[test]
fn reports_no_stp_without_verdict() -> Result<(), Box<dyn std::error::Error>> {
    let fixtures = crate::capture_paths::CapturePaths::new()?;
    let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .arg("observe")
        .arg(fixtures.path("lldp.pcap"))
        .output()?;
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout)?;
    assert!(text.contains(&format!(
        "Capture: {}",
        fixtures.path("lldp.pcap").display().to_string().escape_debug()
    )));
    assert!(text.contains("frames=1 stp=0"));
    assert!(text.contains("timestamp_regressions=0 missing_timestamps=0"));
    assert!(text.contains("STP observation: complete"));
    assert!(!text.contains("PASS"));
    Ok(())
}

#[test]
fn reports_expected_synthetic_stp_fields() -> Result<(), Box<dyn std::error::Error>> {
    let fixtures = crate::capture_paths::CapturePaths::new()?;
    let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .arg("observe")
        .arg(fixtures.path("linux-stp.pcap"))
        .output()?;
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout)?;
    assert!(text.contains("02:00:00:00:00:02 (priority=32768 extension=0)"));
    assert!(text.contains("frames=1 stp=1"));
    assert!(text.contains("event=1 time=0ns"));
    Ok(())
}

#[test]
fn reports_replay_time_regressions() -> Result<(), Box<dyn std::error::Error>> {
    let source = crate::captures::LINUX_STP;
    let header = source.get(..24).ok_or("missing PCAP header")?;
    let record = source.get(24..).ok_or("missing PCAP record")?;
    let directory =
        std::env::temp_dir().join(format!("l2solver-replay-time-{}", std::process::id()));
    std::fs::create_dir(&directory)?;
    for (name, second, expected_status, expected_text) in [
        ("expiry.pcap", 21_u32, 0, "observation expired"),
        ("regression.pcap", 0_u32, 3, "timestamp_regressions=1"),
        ("truncated.pcap", 2_u32, 3, "truncated=3"),
    ] {
        let mut capture = header.to_vec();
        for seconds in [1_u32, second, second + 1] {
            // Keep generated frame bytes intact and alter only record timestamps
            let record_start = capture.len();
            capture.extend_from_slice(&seconds.to_le_bytes());
            capture.extend_from_slice(&0_u32.to_le_bytes());
            capture.extend_from_slice(record.get(8..).ok_or("missing record lengths")?);
            if name == "truncated.pcap" {
                capture
                    .get_mut(record_start + 12..record_start + 16)
                    .ok_or("missing original length")?
                    .copy_from_slice(&100_u32.to_le_bytes());
            }
        }
        let path = directory.join(name);
        std::fs::write(&path, capture)?;
        let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
            .arg("observe")
            .arg(path)
            .output()?;
        assert_eq!(output.status.code(), Some(expected_status));
        let text = String::from_utf8(output.stdout)?;
        assert!(text.contains(expected_text));
        assert!(text.contains("event=1 time=0ns"));
        if name == "expiry.pcap" {
            assert!(text.contains("event=3 time=21000000000ns"));
        }
    }
    std::fs::remove_dir_all(directory)?;
    Ok(())
}

#[test]
fn malformed_capture_returns_incomplete() -> Result<(), Box<dyn std::error::Error>> {
    let fixtures = crate::capture_paths::CapturePaths::new()?;
    let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .arg("observe")
        .arg(fixtures.path("short.pcap"))
        .output()?;
    assert_eq!(output.status.code(), Some(3));
    let text = String::from_utf8(output.stdout)?;
    assert!(text.contains("malformed Ethernet"));
    assert!(text.contains("STP observation: incomplete"));
    Ok(())
}

#[test]
fn malformed_iteration_names_input() -> Result<(), Box<dyn std::error::Error>> {
    let temporary = tempfile::tempdir()?;
    let path = temporary.path().join("truncated-record.pcap");
    let mut capture = crate::captures::LLDP
        .get(..24)
        .ok_or("missing capture header")?
        .to_vec();
    for value in [0_u32, 0, 14, 14] {
        capture.extend_from_slice(&value.to_le_bytes());
    }
    capture.push(0);
    std::fs::write(&path, capture)?;

    let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .args(["capture", "observe"])
        .arg(&path)
        .output()?;
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr)?;
    let path = path.display().to_string();
    assert!(stderr.contains(&path), "{stderr}");
    assert_eq!(stderr.matches(&path).count(), 1, "{stderr}");
    Ok(())
}

#[test]
fn counts_semantic_invalidity_as_incomplete() -> Result<(), Box<dyn std::error::Error>> {
    let mut capture = crate::captures::LLDP
        .get(..24)
        .ok_or("missing capture header")?
        .to_vec();
    // End-only LLDP parses mechanically but lacks all mandatory fields
    let mut frame = vec![0; 12];
    frame.extend_from_slice(&[0x88, 0xcc, 0, 0]);
    for value in [1_u32, 0, 16, 16] {
        capture.extend_from_slice(&value.to_le_bytes());
    }
    capture.extend_from_slice(&frame);
    let directory = std::env::temp_dir().join(format!(
        "l2solver-invalid-observation-{}",
        std::process::id()
    ));
    std::fs::create_dir(&directory)?;
    let path = directory.join("invalid.pcap");
    std::fs::write(&path, capture)?;
    let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .arg("observe")
        .arg(path)
        .output()?;
    assert_eq!(output.status.code(), Some(3));
    assert!(
        String::from_utf8(output.stdout)?
            .contains("frames=1 stp=0 malformed=0 invalid=1 unsupported_stp=0 truncated=0")
    );
    std::fs::remove_dir_all(directory)?;
    Ok(())
}

#[test]
fn counts_unsupported_stp_as_incomplete() -> Result<(), Box<dyn std::error::Error>> {
    let mut capture = crate::captures::LINUX_STP.to_vec();
    *capture.get_mut(59).ok_or("missing STP version byte")? = 3;
    let directory =
        std::env::temp_dir().join(format!("l2solver-unsupported-stp-{}", std::process::id()));
    std::fs::create_dir(&directory)?;
    let path = directory.join("unsupported.pcap");
    std::fs::write(&path, capture)?;

    let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .arg("observe")
        .arg(&path)
        .output()?;
    assert_eq!(output.status.code(), Some(3));
    let text = String::from_utf8(output.stdout)?;
    assert!(text.contains("unsupported STP protocol version 3"));
    assert!(text.contains("unsupported_stp=1"));
    std::fs::remove_dir_all(directory)?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn closed_pipe_keeps_incomplete_status() -> Result<(), Box<dyn std::error::Error>> {
    let fixtures = crate::capture_paths::CapturePaths::new()?;
    let mut process = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .arg("observe")
        .arg(fixtures.path("short.pcap"))
        .stdout(Stdio::piped())
        .spawn()?;
    drop(process.stdout.take().ok_or("missing stdout")?);

    assert_eq!(process.wait()?.code(), Some(3));
    Ok(())
}

fn block(kind: u32, body: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let length = u32::try_from(body.len() + 12)?;
    let mut bytes = kind.to_le_bytes().to_vec();
    bytes.extend_from_slice(&length.to_le_bytes());
    bytes.extend_from_slice(body);
    bytes.extend_from_slice(&length.to_le_bytes());
    Ok(bytes)
}

#[test]
fn reports_missing_simple_packet_timestamp() -> Result<(), Box<dyn std::error::Error>> {
    let capture = stp_capture(&[None])?;
    let directory =
        std::env::temp_dir().join(format!("l2solver-missing-time-{}", std::process::id()));
    std::fs::create_dir(&directory)?;
    let path = directory.join("simple.pcapng");
    std::fs::write(&path, capture)?;
    let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .arg("observe")
        .arg(path)
        .output()?;
    assert_eq!(output.status.code(), Some(3));
    let text = String::from_utf8(output.stdout)?;
    assert!(text.contains("missing_timestamps=1"));
    assert!(text.contains("time=0ns"));
    assert!(text.contains("frames=1 stp=1"));
    assert!(text.contains("event=1 time=0ns"));
    std::fs::remove_dir_all(directory)?;
    Ok(())
}

fn stp_capture(times: &[Option<u64>]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut capture = block(
        0x0a0d_0d0a,
        &[
            0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ],
    )?;
    let mut interface = vec![1, 0, 0, 0, 0xff, 0xff, 0, 0];
    // Use whole seconds in enhanced packets and simple packets for untimed frames
    interface.extend_from_slice(&[9, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    capture.extend(block(1, &interface)?);
    let frame = crate::captures::LINUX_STP
        .get(40..)
        .ok_or("missing frame")?;
    let length = u32::try_from(frame.len())?.to_le_bytes();
    for time in times {
        let mut packet = Vec::new();
        let kind = if let Some(ticks) = time {
            packet.extend_from_slice(&0_u32.to_le_bytes());
            packet.extend_from_slice(&u32::try_from(ticks >> 32)?.to_le_bytes());
            packet.extend_from_slice(&u32::try_from(ticks & 0xffff_ffff)?.to_le_bytes());
            packet.extend_from_slice(&length);
            6
        } else {
            3
        };
        packet.extend_from_slice(&length);
        packet.extend_from_slice(frame);
        packet.resize(packet.len().next_multiple_of(4), 0);
        capture.extend(block(kind, &packet)?);
    }
    Ok(capture)
}

#[test]
fn counts_adjacent_regressions_during_recovery() -> Result<(), Box<dyn std::error::Error>> {
    let capture = stp_capture(&[
        Some(5),
        Some(10),
        None,
        Some(7),
        Some(7),
        Some(8),
        Some(10),
        Some(11),
    ])?;
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("recovery.pcapng");
    std::fs::write(&path, capture)?;
    let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .args(["capture", "observe"])
        .arg(path)
        .output()?;
    assert_eq!(output.status.code(), Some(3));
    let text = String::from_utf8(output.stdout)?;
    assert!(
        text.contains("timestamp_regressions=1 missing_timestamps=1"),
        "{text}"
    );
    for event in 2..=7 {
        assert!(text.contains(&format!("event={event} time=5000000000ns")));
    }
    assert!(text.contains("event=8 time=6000000000ns"));
    Ok(())
}

#[test]
fn preserves_unsupported_timestamp_span() -> Result<(), Box<dyn std::error::Error>> {
    let capture = stp_capture(&[Some(0), Some(u64::MAX)])?;
    let directory = std::env::temp_dir().join(format!("l2solver-range-{}", std::process::id()));
    std::fs::create_dir(&directory)?;
    let path = directory.join("range.pcapng");
    std::fs::write(&path, capture)?;
    let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .arg("observe")
        .arg(&path)
        .output()?;
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr)?;
    assert!(stderr.contains("exceeds the observation clock range"));
    assert!(stderr.contains("capture dump"), "{stderr}");
    assert!(!stderr.contains("inspect"), "{stderr}");
    // Follow the suggested command on the same capture to check the original ticks
    let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .args(["capture", "dump"])
        .arg(&path)
        .output()?;
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout)?;
    let records: Vec<serde_json::Value> = text
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(records.len(), 3);
    assert_eq!(
        records
            .get(1)
            .and_then(|value| value.pointer("/timestamp/ticks")),
        Some(&serde_json::json!(u64::MAX))
    );
    assert_eq!(
        records
            .get(1)
            .and_then(|value| value.pointer("/timestamp/radix")),
        Some(&serde_json::json!(10))
    );
    assert_eq!(
        records
            .get(1)
            .and_then(|value| value.pointer("/timestamp/exponent")),
        Some(&serde_json::json!(0))
    );
    assert_eq!(
        records.get(2).and_then(|value| value.get("record_type")),
        Some(&serde_json::json!("source_collection"))
    );
    std::fs::remove_dir_all(directory)?;
    Ok(())
}
