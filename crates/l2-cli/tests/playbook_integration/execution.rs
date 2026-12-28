use crate::capture_paths::CapturePaths;
use crate::support::{EXTENDED, HISTORY, SELECT, WIFI, WIRED, run};
use std::{error::Error, fs};

#[test]
fn check_then_publish() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    let plan = format!("version = 1\n{WIRED}{WIFI}");
    run(&files, &plan, true, 0)?;
    assert!(!files.path("wired.json").exists());
    assert!(!files.path("wifi.html").exists());
    run(&files, &plan, false, 3)?;
    let report: serde_json::Value = serde_json::from_slice(&fs::read(files.path("wired.json"))?)?;
    assert_eq!(report.get("analysis_complete"), Some(&true.into()));
    assert!(fs::read_to_string(files.path("wifi.html"))?.starts_with("<!doctype html>"));
    Ok(())
}

#[test]
fn findings_follow_policy() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    fs::write(files.path("policy.json"), r#"{"allow_untagged":false}"#)?;
    let plan = format!("version = 1\nfail_on_findings = true\n{WIRED}policy = 'policy.json'\n");
    run(&files, &plan, false, 4)?;
    assert!(files.path("wired.json").is_file());
    Ok(())
}

#[test]
fn preflight_preserves_existing_files() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    fs::write(files.path("wifi.html"), "original")?;
    run(&files, &format!("version = 1\n{WIRED}{WIFI}"), false, 1)?;
    assert!(!files.path("wired.json").exists());
    assert_eq!(fs::read_to_string(files.path("wifi.html"))?, "original");
    Ok(())
}

#[test]
fn rejects_invalid_plans() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    fs::write(files.path("bad.pcap"), b"invalid")?;
    for plan in [
        "version = 1\nsteps = []".to_owned(),
        format!("version = 2\n{WIRED}"),
        format!("version = 1\nremote = true\n{WIRED}"),
        format!("version = 1\n{WIRED}interface = 'eth0'"),
        format!("version = 1\n{WIRED}{WIRED}"),
        format!("version = 1\n{WIRED}#{}", "x".repeat(65536)),
        format!("version = 1\n{WIRED}policy = 'bad.pcap'"),
    ] {
        run(&files, &plan, true, 1)?;
    }
    for (old, new) in [
        ("wired", "active"),
        ("lldp.pcap", "-"),
        ("lldp.pcap", "../outside"),
        ("lldp.pcap", "https://example.org/file"),
        ("lldp.pcap", "bad.pcap"),
        ("wired.json", "out.txt"),
    ] {
        run(
            &files,
            &format!("version = 1\n{}", WIRED.replace(old, new)),
            true,
            1,
        )?;
    }
    assert!(!files.path("wired.json").exists());
    Ok(())
}

#[test]
fn step_limit_and_status_precedence() -> Result<(), Box<dyn Error>> {
    use std::fmt::Write;
    let files = CapturePaths::new()?;
    fs::write(files.path("policy.json"), r#"{"allow_untagged":false}"#)?;
    let mut plan = format!("version = 1\nfail_on_findings = true\n{WIFI}");
    for index in 1..16 {
        writeln!(
            plan,
            "{}policy = 'policy.json'",
            WIRED.replace("wired.json", &format!("{index}.json"))
        )?;
    }
    run(&files, &format!("{plan}{WIRED}"), true, 1)?;
    run(&files, &plan, false, 3)?;
    assert!(files.path("15.json").is_file());
    Ok(())
}

#[test]
fn malformed_capture_leaves_no_report() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    fs::write(files.path("lldp.pcap"), b"invalid")?;
    run(&files, &format!("version = 1\n{WIRED}"), false, 1)?;
    assert!(!files.path("wired.json").exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn rejects_symlinks() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    std::os::unix::fs::symlink("lldp.pcap", files.path("alias.pcap"))?;
    run(
        &files,
        &format!("version = 1\n{}", WIRED.replace("lldp.pcap", "alias.pcap")),
        true,
        1,
    )?;
    std::os::unix::fs::symlink("missing", files.path("wired.json"))?;
    run(&files, &format!("version = 1\n{WIRED}"), false, 1)?;
    assert!(!files.path("missing").exists());
    Ok(())
}

#[test]
fn local_names_with_spaces() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    fs::rename(files.path("lldp.pcap"), files.path("floor 1.pcap"))?;
    let plan = WIRED
        .replace("lldp.pcap", "floor 1.pcap")
        .replace("wired.json", "floor 1.html");
    run(&files, &format!("version = 1\n{plan}"), false, 0)?;
    assert!(files.path("floor 1.html").is_file());
    Ok(())
}

#[test]
fn rejects_bad_graph_and_limits() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    for plan in [
        EXTENDED.replace("id = \"snapshot\"", "id = \"compare\""),
        EXTENDED.replace(
            "id = \"snapshot\"",
            "id = \"snapshot\"\ndepends_on = ['compare']",
        ),
        EXTENDED.replace("[\"snapshot\"]", "[]"),
        EXTENDED.replace("[\"snapshot\"]", "['missing']"),
        EXTENDED.replace("max_parallel = 2", "max_parallel = 0"),
        EXTENDED.replace("max_parallel = 2", "max_input_bytes = 1"),
        EXTENDED.replace("max_parallel = 2", "max_output_bytes = 1"),
        EXTENDED.replace("run.json", "fields.json"),
    ] {
        run(&files, &plan, true, 1)?;
    }
    Ok(())
}

#[test]
fn continues_only_independent_work() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    fs::write(files.path("bad.pcap"), "invalid")?;
    let plan = format!(
        "version = 1\non_failure = 'continue'\nmanifest = 'run.json'\n{}id = 'broken'\n{WIFI}depends_on = ['broken']\n{WIRED}",
        WIRED
            .replace("lldp.pcap", "bad.pcap")
            .replace("wired.json", "bad.json")
    );
    run(&files, &plan, false, 1)?;
    assert!(files.path("wired.json").exists());
    assert!(!files.path("wifi.html").exists());
    let report = fs::read_to_string(files.path("run.json"))?;
    assert!(report.contains("blocked") && report.contains("failed"));
    let value: serde_json::Value = serde_json::from_str(&report)?;
    assert_eq!(value.get("outcome"), Some(&"failed".into()));
    Ok(())
}

#[test]
fn example_checks_without_publication() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    run(
        &files,
        include_str!("../../playbooks/offline.toml"),
        true,
        0,
    )?;
    run(
        &files,
        include_str!("../../playbooks/wireless.toml"),
        true,
        0,
    )?;
    assert!(!files.path("wireless-plan.json").exists());
    assert!(!files.path("schedule.json").exists());
    assert!(!files.path("manifest.json").exists());
    assert!(!files.path("inventory.json.receipt.json").exists());
    Ok(())
}

#[test]
fn rejects_ambiguous_steps() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    for plan in [
        EXTENDED.replace("id = \"fields\"", "id = ''"),
        EXTENDED.replace("[\"snapshot\"]", "['snapshot','snapshot']"),
        EXTENDED.replace("packet = 1", "packet = 0"),
        EXTENDED.replace("packet = 1", "packet = 1\nshell = 'echo'"),
        EXTENDED.replace("packet = 1", "packet = 1\ncompare = 4294967296"),
        EXTENDED.replace("fields.json", "base.json.receipt.json"),
        EXTENDED.replace("max_parallel = 2", "max_parallel = 5"),
        EXTENDED.replace("max_parallel = 2", "max_output_bytes = 33554433"),
    ] {
        run(&files, &plan, true, 1)?;
    }
    Ok(())
}

#[test]
fn stop_blocks_later_batches() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    let plan = format!("version = 1\non_failure = 'continue'\n{WIRED}on_failure = 'stop'\n{WIFI}");
    fs::write(files.path("lldp.pcap"), "invalid")?;
    run(&files, &plan, false, 1)?;
    assert!(!files.path("wifi.html").exists());
    Ok(())
}

#[test]
fn rejects_invalid_options_before_publication() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    for invalid in [
        HISTORY.replace("250", "0"),
        HISTORY.replace("air.txt", "air.json"),
        HISTORY.replace("history.json", "history.txt"),
        SELECT.replace("compare = 1", ""),
        SELECT.replace("[2]", "[1]"),
        SELECT.replace("[2]", "[0]"),
        SELECT.replace("lldp.pcap", "../lldp.pcap"),
    ] {
        run(&files, &format!("version = 1\n{WIRED}{invalid}"), false, 1)?;
        assert!(!files.path("wired.json").exists());
    }
    Ok(())
}
