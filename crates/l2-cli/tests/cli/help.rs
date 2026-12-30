use crate::help_support::render_help;
use std::process::Command;

#[test]
fn short_help_developer_namespace_hidden() -> Result<(), Box<dyn std::error::Error>> {
    let text = render_help(&["-h"])?;
    assert!(!text.contains("l2solver dev --help"));
    assert!(!text.contains("Internal diagnostics"));
    Ok(())
}

#[test]
fn long_help_matches_enabled_diagnostics() -> Result<(), Box<dyn std::error::Error>> {
    // Keep one binary smoke test to confirm stdout/exit-status wiring for --help
    let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .arg("--help")
        .output()?;
    assert!(output.status.success());
    assert_eq!(output.stderr, b"");
    let text = String::from_utf8(output.stdout)?;
    assert_eq!(
        text.contains("l2solver dev --help"),
        cfg!(feature = "dev-tools")
    );
    assert_eq!(
        text.contains("fixture tooling"),
        cfg!(feature = "dev-fixtures")
    );
    assert!(!text.contains("dev  Internal diagnostics"));
    assert!(text.contains("Exit status:"));
    assert!(text.contains(if cfg!(feature = "workbench") {
        "3  Assessment, collection, export, or workbench result is incomplete"
    } else {
        "3  Assessment or collection result is incomplete"
    }));
    assert!(text.contains(if cfg!(any(feature = "workbench", feature = "live")) {
        "4  Active findings, findings with --fail-on-findings/--ci, or baseline changes with --fail-on-change"
    } else {
        "4  Findings with --fail-on-findings/--ci, or baseline changes with --fail-on-change"
    }));
    assert!(text.contains("130  Command interrupted"));
    assert!(!text.contains("3  Assessment incomplete"));
    assert!(!text.contains("4  Confirmed findings when --fail-on-findings is selected"));
    Ok(())
}

#[test]
fn subcommand_help_is_scoped() -> Result<(), Box<dyn std::error::Error>> {
    let text = render_help(&["capture", "--help"])?;
    assert!(text.contains("inspect"));
    assert!(text.contains("observe"));
    assert!(text.contains("dump"));
    assert!(!text.contains("baseline create"));
    Ok(())
}

#[test]
fn root_help_uses_capture_inspect() -> Result<(), Box<dyn std::error::Error>> {
    let text = render_help(&["--help"])?;
    assert!(text.contains("l2solver capture inspect traffic.pcapng"));
    assert!(text.contains("l2solver capture inspect -- -trace.pcap"));
    assert!(!text.contains("l2solver inspect "));
    assert!(
        !text
            .lines()
            .any(|line| line.trim_start().starts_with("inspect "))
    );
    Ok(())
}

#[cfg(feature = "workbench")]
#[test]
fn report_defaults_text() -> Result<(), Box<dyn std::error::Error>> {
    for args in [
        &["workbench", "review", "--help"][..],
        &["workbench", "correlate", "--help"][..],
        &["workbench", "journal", "review", "--help"][..],
        &["workbench", "carrier-results", "list", "--help"][..],
        &["workbench", "carrier-results", "show", "--help"][..],
        &["workbench", "carrier-results", "sources", "--help"][..],
    ] {
        let text = render_help(args)?;
        assert!(text.contains("[default: text]"), "{args:?}: {text}");
    }
    let carrier = render_help(&["workbench", "carrier-results", "--help"])?;
    assert!(carrier.contains("report pages or exported bytes"));
    assert!(!carrier.contains("JSON pages"));

    let review = render_help(&["workbench", "review", "--help"])?;
    assert!(review.contains("Choose text, JSON, or HTML report output"));
    Ok(())
}

#[cfg(feature = "workbench")]
#[test]
fn directory_commands_explain_formats() -> Result<(), Box<dyn std::error::Error>> {
    for args in [
        &["workbench", "index", "--help"][..],
        &["workbench", "stream", "--help"][..],
        &["workbench", "carrier-results", "discover", "--help"][..],
    ] {
        let text = render_help(args)?;
        assert!(text.contains("[default: text]"), "{args:?}: {text}");
        assert!(
            text.contains("text summary") && text.contains("JSON receipt"),
            "{args:?}: {text}"
        );
    }
    Ok(())
}

#[test]
fn assess_help() -> Result<(), Box<dyn std::error::Error>> {
    let text = render_help(&["assess", "--help"])?
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for detail in [
        "offline capture",
        "--interface",
        "mutually exclusive",
        "--duration",
        "--packets",
        "1s to 5m",
        "1 to 10000",
        "Production builds include live capture",
        "Custom Cargo builds",
        "--features live",
        "standard output",
        "--format",
        "text, JSON, or HTML",
        "--output",
    ] {
        assert!(text.contains(detail), "missing {detail}: {text}");
    }
    Ok(())
}

#[test]
fn observe_help_is_specific() -> Result<(), Box<dyn std::error::Error>> {
    let text = render_help(&["capture", "observe", "--help"])?
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for detail in ["STP", "advertisements", "root changes", "capture time"] {
        assert!(text.contains(detail), "missing {detail}: {text}");
    }
    Ok(())
}

#[cfg(feature = "workbench")]
#[test]
fn help_explains_incomplete_exit_status() -> Result<(), Box<dyn std::error::Error>> {
    for help in ["-h", "--help"] {
        let text = render_help(&["workbench", "export", help])?
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(text.contains("binary stdout"));
        assert!(text.contains("--output"));
        assert!(text.contains("new file"));
        assert!(text.contains("incomplete case"));
        assert!(text.contains("exit status 3"));
        assert!(text.contains("stderr"));
    }
    Ok(())
}

#[cfg(feature = "workbench")]
#[test]
fn extract_all_help_describes_retained_case_artifacts() -> Result<(), Box<dyn std::error::Error>> {
    let text = render_help(&["workbench", "extract-all", "--help"])?
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        text.contains("already retained"),
        "missing retention scope: {text}"
    );
    assert!(text.contains("Materialize recovered artifacts"), "{text}");
    assert!(text.contains("Case"), "missing Case context: {text}");
    Ok(())
}

#[cfg(feature = "workbench")]
#[test]
fn help_reconstruction_defaults_complete_routes() -> Result<(), Box<dyn std::error::Error>> {
    let text = render_help(&["workbench", "build", "--help"])?;
    for option in [
        "--max-frames",
        "--max-bytes",
        "--max-units",
        "--max-sessions",
        "--max-datagrams",
        "--max-range-bytes",
        "--max-range-observations",
        "--max-range-retained-bytes",
    ] {
        assert!(text.contains(option), "missing {option}");
    }
    assert!(text.contains("16777216"));
    assert!(text.contains("65536"));
    assert!(text.contains("16384"));
    assert!(text.contains("workbench stream"));
    assert!(text.contains("workbench index"));
    Ok(())
}

#[cfg(feature = "workbench")]
#[test]
fn expand_help_explains_zip_budget() -> Result<(), Box<dyn std::error::Error>> {
    let text = render_help(&["workbench", "expand", "--help"])?
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(text.contains("--max-zip-work-bytes"));
    assert!(
        text.contains("charged before extraction across all ZIPs, including failed validation")
    );
    assert!(text.contains("[default: 67108864]"));
    Ok(())
}

#[cfg(feature = "workbench")]
#[test]
fn tshark_journal_count_budget_precisely() -> Result<(), Box<dyn std::error::Error>> {
    let tshark = render_help(&["workbench", "tshark", "--help"])?;
    assert!(tshark.contains("source-frame-count output"), "{tshark}");

    let journal = render_help(&["workbench", "journal", "import-tshark", "--help"])?;
    for text in ["L2Solver", "TShark", "receipt", "source hash and length"] {
        assert!(journal.contains(text), "missing {text}: {journal}");
    }
    assert!(!journal.contains("TShark JSON report"), "{journal}");
    Ok(())
}

#[test]
fn root_help_groups_public_commands_once() -> Result<(), Box<dyn std::error::Error>> {
    let text = render_help(&["--help"])?;
    let commands = text.split_once("Options:").ok_or("missing options")?.0;
    assert!(commands.contains("Capture and assessment"));
    if cfg!(feature = "workbench") {
        assert!(commands.contains("Evidence review"));
        assert!(commands.contains("Recovery and investigation"));
        let workbench = render_help(&["workbench", "--help"])?;
        assert!(workbench.contains("l2solver workbench <COMMAND> --help"));
        assert!(workbench.contains("Decode and reconstruct"));
    }
    for command in l2_cli::arguments::command()
        .get_subcommands()
        .filter(|c| !c.is_hide_set())
    {
        let name = command.get_name();
        let count = commands
            .lines()
            .filter(|line| line.starts_with("  "))
            .filter(|line| line.split("  ").any(|word| word == name))
            .count();
        assert_eq!(count, 1, "{name} in {commands}");
    }
    Ok(())
}
