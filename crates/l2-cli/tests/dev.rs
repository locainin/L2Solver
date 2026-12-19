#![cfg(feature = "dev-tools")]

use std::{error::Error, process::Command};

#[test]
fn limits_distinguish_budgets_streaming_ceiling() -> Result<(), Box<dyn Error>> {
    let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .args(["dev", "limits"])
        .output()?;

    assert!(output.status.success());
    let text = String::from_utf8(output.stdout)?;
    let default = l2_pcap::CaptureLimits::default();
    let streaming = l2_pcap::CaptureLimits::STREAMING;
    assert!(text.contains(&format!(
        "capture.default.max_input_bytes={}",
        default.max_input_bytes()
    )));
    assert!(text.contains(&format!(
        "capture.default.max_records={}",
        default.max_records()
    )));
    assert!(text.contains(&format!(
        "capture.streaming.max_input_bytes={}",
        streaming.max_input_bytes()
    )));
    assert!(text.contains(&format!(
        "capture.streaming.max_records={}",
        streaming.max_records()
    )));
    assert!(!text.lines().any(|line| {
        matches!(
            line.split_once('='),
            Some(("capture.max_input_bytes" | "capture.max_records", _))
        )
    }));
    Ok(())
}

#[test]
fn diagnostic_names_describe_their_output() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let input = directory.path().join("document.json");
    let plan = ["check"];
    let document = serde_json::json!({"plan": plan, "other": 7});
    std::fs::write(&input, serde_json::to_vec(&document)?)?;
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_l2solver"))
            .arg("dev")
            .args(args)
            .arg(&input)
            .output()
    };

    let shown = run(&["show-plan"])?;
    assert!(shown.status.success(), "{shown:?}");
    assert_eq!(serde_json::from_slice::<Vec<String>>(&shown.stdout)?, plan);
    let pretty = run(&["json", "pretty"])?;
    assert!(pretty.status.success(), "{pretty:?}");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&pretty.stdout)?,
        document
    );

    std::fs::write(&input, b"{}")?;
    let missing = run(&["show-plan"])?;
    assert_eq!(missing.status.code(), Some(1));
    assert_eq!(missing.stdout, b"");
    assert!(String::from_utf8(missing.stderr)?.contains("does not contain a plan"));
    Ok(())
}

#[test]
fn renamed_diagnostics_accept_old_spellings() -> Result<(), Box<dyn Error>> {
    use l2_cli::arguments::parse_from;

    for (current, legacy) in [
        (&["show-plan"][..], &["planner"][..]),
        (&["json", "pretty"], &["report", "render"]),
        (&["capture", "frames"], &["pcapng", "blocks"]),
        (&["canary", "length"], &["canary", "inspect"]),
    ] {
        let parse = |args: &[&str]| {
            parse_from(
                ["l2solver", "dev"]
                    .into_iter()
                    .chain(args.iter().copied())
                    .chain(["input"]),
            )
        };
        assert_eq!(parse(current)?, parse(legacy)?);
    }
    Ok(())
}
