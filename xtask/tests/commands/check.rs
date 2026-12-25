use std::ffi::OsStr;

use super::specifications;

#[test]
fn check_commands_keep_execution_order() {
    let commands = specifications();
    let subcommands = commands
        .iter()
        .map(|command| command.arguments().first().map(AsRef::as_ref))
        .collect::<Vec<Option<&OsStr>>>();

    assert_eq!(
        subcommands,
        [
            "fmt", "deny", "deny", "clippy", "clippy", "clippy", "clippy", "build", "nextest",
            "test",
        ]
        .map(|command| Some(OsStr::new(command)))
    );
}

#[test]
fn check_gates_are_offline_locked_and_cover_all_variants() {
    let commands = specifications();
    for command in &commands {
        assert_eq!(command.program(), "cargo");
        let args = command.arguments();
        // Every non-fmt/non-deny step must stay offline and locked
        if matches!(
            args.first().and_then(|arg| arg.to_str()),
            Some("clippy" | "build" | "nextest" | "test")
        ) {
            assert!(args.iter().any(|arg| arg == "--offline"), "{args:?}");
            assert!(args.iter().any(|arg| arg == "--locked"), "{args:?}");
        }
    }

    let has = |needle: &[&str]| {
        commands.iter().any(|command| {
            needle
                .iter()
                .all(|expected| command.arguments().iter().any(|arg| arg == expected))
        })
    };

    assert!(has(&["deny", "--frozen", "check"]));
    assert!(has(&[
        "deny",
        "--frozen",
        "--manifest-path",
        "fuzz/Cargo.toml",
        "check"
    ]));
    assert!(has(&[
        "clippy",
        "--workspace",
        "--all-targets",
        "--all-features",
        "-D",
        "warnings"
    ]));
    assert!(has(&[
        "clippy",
        "--package",
        "l2-cli",
        "--no-default-features",
        "-D",
        "warnings"
    ]));
    assert!(has(&[
        "clippy",
        "--package",
        "l2-cli",
        "--no-default-features",
        "--features",
        "live",
        "-D",
        "warnings"
    ]));
    assert!(has(&[
        "clippy",
        "--manifest-path",
        "fuzz/Cargo.toml",
        "--all-targets",
        "-D",
        "warnings"
    ]));
    assert!(has(&[
        "build",
        "--package",
        "l2-helper",
        "l2-capture-helper"
    ]));
    assert!(has(&[
        "nextest",
        "run",
        "--workspace",
        "--all-targets",
        "--all-features"
    ]));
    assert!(has(&["test", "--workspace", "--all-features", "--doc"]));
}
