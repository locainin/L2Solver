//! The installed binary should advertise only commands available in this build

use std::process::Command;

#[test]
fn recovery_commands_follow_build_features() -> Result<(), Box<dyn std::error::Error>> {
    for (parent, command) in [
        (None, "workbench"),
        (None, "extract"),
        (None, "export"),
        (None, "cache"),
        (None, "refine"),
        (Some("capture"), "tcp-range"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
            .args(parent)
            .args([command, "--help"])
            .output()?;
        let expected = if cfg!(feature = "workbench") { 0 } else { 2 };
        assert_eq!(output.status.code(), Some(expected), "{command}");
    }
    Ok(())
}

#[test]
fn optional_commands_match_binary_features() -> Result<(), Box<dyn std::error::Error>> {
    for (command, enabled) in [
        ("dev", cfg!(feature = "dev-tools")),
        ("playbook", cfg!(feature = "playbook")),
        (
            "report-stdio",
            cfg!(all(target_os = "linux", feature = "daemon")),
        ),
        ("daemon", cfg!(all(target_os = "linux", feature = "daemon"))),
    ] {
        let help = Command::new(env!("CARGO_BIN_EXE_l2solver"))
            .args([command, "--help"])
            .output()?;
        assert_eq!(
            help.status.code(),
            Some(if enabled { 0 } else { 2 }),
            "{command}"
        );
    }
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "daemon"))]
#[test]
fn report_service_has_finite_limits() -> Result<(), clap::Error> {
    use l2_cli::arguments::parse_from;
    let base = [
        "l2solver",
        "daemon",
        "--socket",
        "local.sock",
        "--report",
        "evidence.json",
    ];
    parse_from(base)?;
    for args in [
        ["--duration", "0"],
        ["--duration", "3601"],
        ["--max-clients", "0"],
        ["--max-clients", "129"],
    ] {
        assert!(parse_from(base.into_iter().chain(args)).is_err());
    }
    Ok(())
}

#[test]
fn offline_review_has_bounded_indices_and_explicit_inputs() -> Result<(), clap::Error> {
    use l2_cli::arguments::parse_from;
    let base = ["l2solver", "capture", "fields", "a.pcap", "--packet"];
    parse_from(
        base.into_iter()
            .chain(["1", "--compare", "2", "--format", "json"]),
    )?;
    for args in [
        &["0"][..],
        &["1", "--compare", "0"],
        &["1", "--format", "bogus"],
    ] {
        assert!(parse_from(base.into_iter().chain(args.iter().copied())).is_err());
    }
    parse_from([
        "l2solver",
        "aggregate",
        "--sensor",
        "a=a.json",
        "--sensor",
        "b=b.json",
    ])?;
    assert!(parse_from(["l2solver", "aggregate"]).is_err());
    Ok(())
}

#[cfg(not(any(feature = "workbench", feature = "live")))]
#[test]
fn reporting_build_excludes_network_operations() {
    let root = l2_cli::arguments::command();
    assert!(root.find_subcommand("active").is_none());
}
