use std::{error::Error, path::Path};

use clap::Parser;
use l2_active_cli::{ActiveCommand, ArpCommand, Cli, OutputFormat};

#[test]
fn lab_args() -> Result<(), Box<dyn Error>> {
    let parsed = Cli::try_parse_from([
        "l2solver-active",
        "arp",
        "lab",
        "--helper",
        "/opt/l2solver/l2solver-active-helper",
        "--timeout-ms",
        "12000",
        "--format",
        "json",
    ])?;
    assert_eq!(parsed.active.format, OutputFormat::Json);
    let ActiveCommand::Arp {
        command: ArpCommand::Lab(options),
    } = parsed.active.command
    else {
        return Err("expected ARP lab".into());
    };
    assert_eq!(options.timeout_ms, 12_000);
    assert_eq!(
        options.helper.as_deref(),
        Some(Path::new("/opt/l2solver/l2solver-active-helper"))
    );
    Ok(())
}

#[test]
fn lab_defaults() -> Result<(), Box<dyn Error>> {
    let parsed = Cli::try_parse_from(["l2solver-active", "arp", "lab"])?;
    let ActiveCommand::Arp {
        command: ArpCommand::Lab(options),
    } = parsed.active.command
    else {
        return Err("expected ARP lab".into());
    };
    assert_eq!(options.timeout_ms, 10_000);
    assert!(options.helper.is_none());
    Ok(())
}

#[test]
fn lab_scope() {
    for arguments in [
        ["--interface", "eth0"],
        ["--namespace", "/proc/self/ns/net"],
        ["--frame", "ffffffffffff"],
        ["--helper", "relative-helper"],
    ] {
        assert!(
            Cli::try_parse_from(["l2solver-active", "arp", "lab", arguments[0], arguments[1]])
                .is_err(),
            "accepted {}",
            arguments[0]
        );
    }
}

#[test]
fn lab_bounds() {
    for timeout in ["0", "30001"] {
        assert!(
            Cli::try_parse_from(["l2solver-active", "arp", "lab", "--timeout-ms", timeout])
                .is_err(),
            "accepted timeout {timeout}"
        );
    }
}
