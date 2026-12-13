use std::{
    error::Error,
    path::{Path, PathBuf},
    process::Command,
};

#[path = "child_mode.rs"]
pub mod child_mode;
pub use child_mode::assert_owned;

pub fn helper_path() -> Result<PathBuf, Box<dyn Error>> {
    Ok(std::env::var_os("L2_TEST_ACTIVE_HELPER")
        .ok_or("missing helper")?
        .into())
}

pub fn run_fixture(
    fixture: &str,
    parent: &str,
    extra_env: &[(&str, Option<&str>)],
    expected_markers: &[&str],
) -> Result<(), Box<dyn Error>> {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join(fixture);
    let mut command = Command::new("python3");
    command
        .arg(fixture)
        .arg("--")
        .arg(std::env::current_exe()?)
        .env(child_mode::ENV, parent)
        .args(["--exact", parent, "--nocapture"])
        .env(
            "L2_TEST_ACTIVE_HELPER",
            env!("CARGO_BIN_EXE_l2solver-active-helper"),
        );
    for &(key, value) in extra_env {
        if let Some(val) = value {
            command.env(key, val);
        } else {
            command.env_remove(key);
        }
    }
    let output = command.output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "fixture failed: {stdout} {}",
        String::from_utf8_lossy(&output.stderr)
    );
    for marker in expected_markers {
        assert!(stdout.contains(marker), "missing {marker} in {stdout}");
    }
    Ok(())
}
