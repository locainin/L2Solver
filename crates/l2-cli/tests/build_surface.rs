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
        ("tui", cfg!(feature = "tui")),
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

#[cfg(feature = "tui")]
#[test]
fn dashboard_requires_bounded_distinct_sources() -> Result<(), clap::Error> {
    use l2_cli::arguments::parse_from;
    parse_from(["l2solver", "tui", "offline.pcap"])?;
    parse_from(["l2solver", "tui", "--interface", "eth0", "--packets", "2"])?;
    parse_from(["l2solver", "tui", "one.pcap", "two.pcap"])?;
    parse_from(["l2solver", "tui", "-i", "a", "-i", "b", "--duration", "1s"])?;
    for args in [
        &["a", "b", "c", "d", "e", "f", "g", "h", "i"][..],
        &["a", "a"],
        &["-i", "a", "-i", "a", "--duration", "1s"],
        &["-"],
        &["--interface", "eth0"][..],
        &["file", "--packets", "2"],
        &["file", "--interface", "eth0", "--packets", "2"],
        &["--interface", "eth0", "--duration", "1s", "--packets", "4"],
    ] {
        assert!(parse_from(["l2solver", "tui"].into_iter().chain(args.iter().copied())).is_err());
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
