#![cfg(feature = "dev-tools")]

use std::{error::Error, process::Command};

#[cfg(not(feature = "dev-fixtures"))]
#[test]
fn inspection_requires_dev_fixtures() -> Result<(), Box<dyn Error>> {
    let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .args(["dev", "fixture", "inspect", "lldp"])
        .output()?;

    assert_eq!(output.status.code(), Some(2));
    assert_eq!(output.stdout, []);
    let stderr = String::from_utf8(output.stderr)?;
    assert!(stderr.contains("fixture"), "{stderr}");
    assert!(stderr.contains("Usage:"), "{stderr}");
    Ok(())
}

#[cfg(feature = "dev-fixtures")]
#[test]
fn inspection_finds_fixtures_from_empty_cwd() -> Result<(), Box<dyn Error>> {
    let working_directory = tempfile::tempdir()?;
    for (name, length) in [("lldp", 81), ("linux-stp", 92)] {
        let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
            .args(["dev", "fixture", "inspect", name])
            .current_dir(working_directory.path())
            .output()?;

        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8(output.stdout)?,
            format!("fixture={name} bytes={length}\n")
        );
    }
    Ok(())
}

#[cfg(feature = "dev-fixtures")]
#[test]
fn inspection_rejects_unknown_fixture() -> Result<(), Box<dyn Error>> {
    let working_directory = tempfile::tempdir()?;
    let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .args(["dev", "fixture", "inspect", "unknown"])
        .current_dir(working_directory.path())
        .output()?;

    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout.len(), 0);
    assert!(String::from_utf8(output.stderr)?.contains("unknown fixture"));
    Ok(())
}
