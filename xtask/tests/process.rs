use std::ffi::OsString;
use xtask::process::CommandSpec;

#[test]
fn command_args_avoid_shell_parsing() {
    let spec = CommandSpec::new("cargo")
        .arg("check")
        .arg("$(touch should-not-run)")
        .arg("a; b");

    assert_eq!(spec.program(), OsString::from("cargo"));
    assert_eq!(
        spec.arguments(),
        [
            OsString::from("check"),
            OsString::from("$(touch should-not-run)"),
            OsString::from("a; b")
        ]
    );
}

#[test]
fn command_builder_preserves_argument_order() {
    let spec = CommandSpec::new("cargo").args(["one", "two"]).arg("three");

    assert_eq!(
        spec.arguments(),
        [
            OsString::from("one"),
            OsString::from("two"),
            OsString::from("three")
        ]
    );
}

#[cfg(unix)]
#[test]
fn child_uses_offline_workspace() -> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    std::fs::write(root.path().join("fixture"), b"")?;
    let spec = CommandSpec::new("sh").args([
        "-c",
        r#"test -f fixture && printf '%s/%s' "$CARGO_NET_OFFLINE" "$CARGO_TERM_COLOR""#,
    ]);
    assert_eq!(
        xtask::process::output(root.path(), &spec)?.stdout,
        b"true/never"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn spawn_and_exit_errors_are_distinct() -> Result<(), Box<dyn std::error::Error>> {
    use xtask::process::{ProcessError, output, run};
    let root = tempfile::tempdir()?;
    let missing = CommandSpec::new(root.path().join("missing"));
    let failing = CommandSpec::new("sh").args(["-c", "exit 37"]);
    for result in [
        run(root.path(), &missing),
        output(root.path(), &missing).map(drop),
    ] {
        assert!(
            matches!(result, Err(ProcessError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound)
        );
    }
    for result in [
        run(root.path(), &failing),
        output(root.path(), &failing).map(drop),
    ] {
        assert!(
            matches!(result, Err(ProcessError::Failed { program, code: Some(37) }) if program == "sh")
        );
    }
    Ok(())
}
