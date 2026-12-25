use super::common::{TestResult, run_cli};
use crate::help_support::{parse_usage_error, render_help};
use l2_cli::arguments::{self, CompletionShell};
use std::{fs, io, io::Write, process::Command};

#[test]
fn empty_and_subcommand_help_succeed() -> TestResult {
    // Keep one binary smoke test confirming empty args print root help with exit status 0
    let output = run_cli(&[])?;
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stderr.len(), 0);
    let help = String::from_utf8(output.stdout)?;
    for detail in [
        "Usage: l2solver",
        "extract",
        "refine",
        "cache",
        "completions",
        "Examples:",
        "Exit status:",
    ] {
        assert!(help.contains(detail), "missing {detail} from help:\n{help}");
    }
    assert!(!help.contains("Developer:"));

    for spelling in ["extract", "export"] {
        let help = render_help(&[spelling, "--help"])?;
        for detail in ["Usage: l2solver", "--profile", "Examples:"] {
            assert!(help.contains(detail), "{spelling}: {help}");
        }
    }
    Ok(())
}

#[test]
fn invalid_invocations_and_unknown_options_return_usage_status() -> TestResult {
    // Keep one binary smoke test confirming clap parse errors map to exit status 2 on stderr
    let smoke = run_cli(&["not-a-command"])?;
    assert_eq!(smoke.status.code(), Some(2));
    assert_eq!(smoke.stdout, b"");
    assert_ne!(smoke.stderr, b"");

    for args in [
        &["not-a-command"][..],
        &["extract", "--jobs", "2"][..],
        &["extract", "-o"][..],
        &["export", "-o"][..],
        &["refine", "-o"][..],
    ] {
        let error = parse_usage_error(args)?;
        assert!(!error.to_string().is_empty(), "{args:?}");
    }

    for command in ["extract", "export", "refine"] {
        for flag in ["--bogus", "-z"] {
            for with_input in [false, true] {
                let args: Vec<&str> = if with_input {
                    vec![command, flag, "input.bin"]
                } else {
                    vec![command, flag]
                };
                let error = parse_usage_error(&args)?.to_string();
                assert!(
                    error.contains("Usage:") && error.contains(flag),
                    "{args:?}: {error}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn separator_allows_real_hyphenated_inputs_for_recovery_commands() -> TestResult {
    let temporary = tempfile::tempdir()?;
    fs::write(temporary.path().join("-input.pcap"), crate::captures::LLDP)?;
    fs::write(temporary.path().join("-input.bin"), b"ordinary file input")?;

    for command in ["extract", "export"] {
        let destination = temporary.path().join(command);
        let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
            .current_dir(temporary.path())
            .env("PATH", temporary.path())
            .args([command, "--no-cache", "--progress", "never", "-o"])
            .arg(&destination)
            .args(["--", "-input.pcap"])
            .output()?;
        assert!(
            matches!(output.status.code(), Some(0 | 3)),
            "{command}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(destination.join("manifest.json").is_file(), "{command}");
    }

    let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .current_dir(temporary.path())
        .args([
            "refine",
            "--dry-run",
            "--no-cache",
            "--progress",
            "never",
            "--",
            "-input.bin",
        ])
        .output()?;
    assert!(
        matches!(output.status.code(), Some(0 | 3)),
        "refine: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8(output.stdout)?.contains("Would refine"));
    Ok(())
}

#[test]
fn refinement_only_accepts_serial_jobs() -> TestResult {
    arguments::parse_from(["l2solver", "refine", "input.bin", "--jobs", "1"])?;
    let error =
        parse_usage_error(&["refine", "input.bin", "--jobs", "4", "--dry-run"])?.to_string();
    assert!(
        error.contains("--jobs") && error.contains("serial"),
        "{error}"
    );
    Ok(())
}

#[test]
fn refine_help_describes_supported_inputs_and_owned_results() -> TestResult {
    let help = render_help(&["refine", "--help"])?;
    let normalized = help.split_whitespace().collect::<Vec<_>>().join(" ");
    for detail in [
        "ordinary file or export directory",
        "processes sources serially",
        ".bin",
        "without requiring a PCAP",
        "INPUT.refined",
        "manifest",
        "summary",
        "larger inputs stay in place",
        "bounded PNG and ZIP ranges",
        "--strict-cache",
        "--dry-run",
        "--salvage",
        "supported partial archive members",
        "Reuse verifies full SHA-256 digests of the source and output files",
        "create a fresh result at a trusted destination",
        "atomically replaces",
        "Unrelated existing paths are refused",
        "Use -- before a filename starting with -",
    ] {
        assert!(
            normalized.contains(detail),
            "missing {detail} from refine help:\n{help}"
        );
    }
    Ok(())
}

#[test]
fn completions_generate_scripts_and_propagate_writer_errors() -> TestResult {
    struct ClosedWriter;
    impl Write for ClosedWriter {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("closed"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("closed"))
        }
    }

    for shell in [
        CompletionShell::Bash,
        CompletionShell::Zsh,
        CompletionShell::Fish,
    ] {
        let mut output = Vec::new();
        arguments::generate_completions(shell, &mut output)?;
        let script = String::from_utf8(output)?;
        for word in ["extract", "refine", "cache"] {
            assert!(script.contains(word), "{shell:?} missing {word}");
        }
    }
    assert!(arguments::generate_completions(CompletionShell::Bash, &mut ClosedWriter).is_err());
    Ok(())
}

#[test]
fn unknown_options_never_open_a_matching_capture() -> TestResult {
    let directory = tempfile::tempdir()?;
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_l2solver"))
            .current_dir(directory.path())
            .args(args)
            .output()
    };
    for exists in [false, true] {
        if exists {
            fs::write(directory.path().join("--formatt"), crate::captures::LLDP)?;
        }
        for command in ["assess", "inspect"] {
            let output = run(&[command, "--formatt"])?;
            assert_eq!(output.status.code(), Some(2), "{command} exists={exists}");
            assert_eq!(output.stdout, b"", "{command} exists={exists}");
            assert!(String::from_utf8(output.stderr)?.contains("--formatt"));
        }
    }
    let output = run(&["assess", "--format", "json", "--", "--formatt"])?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice::<serde_json::Value>(&output.stdout)?;
    Ok(())
}
