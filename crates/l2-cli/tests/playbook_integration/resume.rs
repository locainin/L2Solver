use crate::capture_paths::CapturePaths;
use crate::support::{
    EXTENDED, HISTORY, SELECT, WIRED, generated_reports_plan, rejects_legacy_receipt, run,
};
use std::{error::Error, fs};

#[test]
fn verifies_resume_and_dependency_order() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    run(&files, EXTENDED, true, 0)?;
    for name in [
        "run.json",
        "run.html",
        "base.json",
        "compare.txt",
        "fields.json",
    ] {
        assert!(!files.path(name).exists());
    }
    run(&files, EXTENDED, false, 0)?;
    let bytes = fs::read(files.path("run.json"))?;
    let manifest: serde_json::Value = serde_json::from_slice(&bytes)?;
    assert_eq!(manifest.get("outcome"), Some(&"completed".into()));
    assert_eq!(manifest.pointer("/steps/0/id"), Some(&"snapshot".into()));
    assert_eq!(manifest.pointer("/steps/2/id"), Some(&"compare".into()));
    assert!(fs::read_to_string(files.path("run.html"))?.contains("Lab &lt;scope&gt;"));
    run(&files, EXTENDED, false, 0)?;
    assert_eq!(fs::read(files.path("run.json"))?, bytes);
    fs::write(files.path("fields.json"), "changed")?;
    run(&files, EXTENDED, false, 1)?;
    assert_eq!(fs::read_to_string(files.path("fields.json"))?, "changed");
    Ok(())
}

#[test]
fn resumes_after_failure_and_rejects_changed_inputs() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    let plan = format!(
        "version = 1\nresume = true\n{WIRED}{}",
        WIRED
            .replace("wired.json", "next.json")
            .replace("lldp.pcap", "next.pcap")
    );
    fs::write(files.path("next.pcap"), "invalid")?;
    run(&files, &plan, false, 1)?;
    assert!(files.path("wired.json").exists());
    fs::copy(files.path("lldp.pcap"), files.path("next.pcap"))?;
    run(&files, &plan, false, 0)?;
    fs::write(files.path("lldp.pcap"), "changed")?;
    run(&files, &plan, false, 1)?;
    Ok(())
}

#[test]
fn restores_missing_output_only_when_receipt_matches() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    let plan = format!("version = 1\nresume = true\n{WIRED}");
    run(&files, &plan, false, 0)?;
    let path = files.path("wired.json");
    let bytes = fs::read(&path)?;
    fs::remove_file(&path)?;
    run(&files, &plan, false, 0)?;
    assert_eq!(fs::read(&path)?, bytes);
    let receipt = files.path("wired.json.receipt.json");
    let text = fs::read_to_string(&receipt)?;
    fs::write(
        receipt,
        text.replace("\"complete\":true", "\"complete\":false"),
    )?;
    run(&files, &plan, false, 1)?;
    Ok(())
}

#[test]
fn resume_rejects_unverified_outputs_before_running() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    fs::write(files.path("compare.txt"), "unverified")?;
    run(&files, EXTENDED, false, 1)?;
    assert!(!files.path("base.json").exists());
    assert!(!files.path("fields.json").exists());
    Ok(())
}

#[test]
fn resumed_findings_keep_exit_status() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    fs::write(files.path("policy.json"), r#"{"allow_untagged":false}"#)?;
    let plan = format!(
        "version = 1\nfail_on_findings = true\nresume = true\nsummary = 'all.html'\n{WIRED}policy = 'policy.json'\n"
    );
    run(&files, &plan, false, 4)?;
    assert!(fs::read_to_string(files.path("all.html"))?.contains("Overall result: findings"));
    run(&files, &plan, false, 4)?;
    run(
        &files,
        &plan.replace("true\nresume", "false\nresume"),
        false,
        1,
    )?;
    Ok(())
}

#[test]
fn resume_rejects_history_before_loss_tracking() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    let plan = format!("version = 1\nresume = true\n{HISTORY}");
    run(&files, &plan, false, 0)?;
    run(&files, &plan, false, 0)?;

    // Earlier builds of the same package version recorded success even with declared loss
    for name in ["history.json", "air.txt"] {
        rejects_legacy_receipt(&files, name, 2, None)?;
    }
    Ok(())
}

#[test]
fn resume_rejects_reports_before_forensic_count_checks() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    let plan = generated_reports_plan(true);
    run(&files, &plan, false, 0)?;
    run(&files, &plan, false, 0)?;
    run(&files, &plan, true, 0)?;

    for name in ["valid.json", "total.json"] {
        rejects_legacy_receipt(&files, name, 3, Some(2))?;
    }
    Ok(())
}

#[test]
fn check_verifies_orphan_receipt() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    let plan = format!("version = 1\nresume = true\n{SELECT}");
    run(&files, &plan, false, 0)?;
    fs::remove_file(files.path("selected.json"))?;
    run(&files, &plan, true, 0)?;
    fs::copy(files.path("short.pcap"), files.path("lldp.pcap"))?;
    run(&files, &plan, true, 1)?;
    assert!(!files.path("selected.json").exists());
    Ok(())
}
