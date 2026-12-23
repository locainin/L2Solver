//! Exercise command dispatch and Cargo status handling without writing to the user's prefix

#![cfg(target_os = "linux")]

use std::{
    error::Error,
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    process::Command,
};

#[test]
fn install_and_remove_in_custom_prefix() -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let prefix = root.path().join("custom prefix");
    let bin = prefix.join("bin");
    let cargo = root.path().join("cargo");
    let artifact = root.path().join("artifact");
    fs::write(&artifact, b"fixture")?;
    fs::write(root.path().join("Cargo.toml"), "[workspace]\n")?;
    let names = [
        "l2solver",
        "l2-capture-helper",
        "l2solver-active",
        "l2solver-active-helper",
    ];
    let messages = names.map(|name| {
        serde_json::json!({
            "reason": "compiler-artifact", "target": {"name": name}, "executable": artifact,
        })
        .to_string()
    });
    fs::write(root.path().join("messages"), messages.join("\n"))?;
    fs::write(&cargo, "#!/bin/sh\ncat messages\nexit \"$BUILD_STATUS\"\n")?;
    fs::set_permissions(&cargo, fs::Permissions::from_mode(0o700))?;
    let command = |action: &str, status: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_xtask"));
        cmd.current_dir(root.path())
            .env("HOME", root.path())
            .env("CARGO_HOME", root.path())
            .env("CARGO", &cargo)
            .env("BUILD_STATUS", status)
            .arg(action)
            .arg("--root")
            .arg(&prefix);
        cmd
    };

    // A complete artifact stream must not mask an unsuccessful Cargo exit
    let failed = command("install", "1").output()?;
    assert_eq!(failed.status.code(), Some(1));
    assert!(!bin.exists());
    let error = String::from_utf8(failed.stderr)?;
    if fs::metadata("/proc/self")?.uid() == 0 {
        assert!(error.contains("refusing to run Cargo as root"), "{error}");
        return Ok(());
    }
    assert!(error.contains("locked release build failed"), "{error}");
    let installed = command("install", "0").output()?;
    assert!(installed.status.success(), "{installed:?}");
    assert!(String::from_utf8(installed.stdout)?.contains("PATH"));
    for name in names {
        assert_eq!(fs::read(bin.join(name))?, b"fixture");
    }
    // An upgrade with the prefix already on PATH should omit the setup hint
    let path = std::env::var_os("PATH").ok_or("missing PATH")?;
    let search = std::env::join_paths(std::env::split_paths(&path).chain([bin.clone()]))?;
    fs::write(&artifact, b"updated")?;
    let upgraded = command("install", "0").env("PATH", search).output()?;
    assert!(upgraded.status.success(), "{upgraded:?}");
    assert!(!String::from_utf8(upgraded.stdout)?.contains("PATH"));
    assert_eq!(fs::read(bin.join("l2solver"))?, b"updated");

    // A missing managed file must not prevent cleanup of the remaining files and marker
    fs::remove_file(bin.join("l2solver"))?;
    let removed = command("uninstall", "0").output()?;
    assert!(removed.status.success(), "{removed:?}");
    assert_eq!(fs::read_dir(&bin)?.count(), 0);
    let repeated = command("uninstall", "0").output()?;
    assert!(repeated.status.success());
    assert!(String::from_utf8(repeated.stdout)?.contains("no L2Solver binaries"));
    Ok(())
}

#[test]
fn missing_home_requires_an_explicit_destination() -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    fs::write(root.path().join("Cargo.toml"), "[workspace]\n")?;
    let is_root = fs::metadata("/proc/self")?.uid() == 0;
    for command in ["install", "uninstall"] {
        // Root is rejected before the destination is resolved for builds
        if is_root && command == "install" {
            continue;
        }
        let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
            .current_dir(root.path())
            .env_remove("HOME")
            .env_remove("CARGO_HOME")
            .env("CARGO", root.path().join("no-build"))
            .arg(command)
            .output()?;
        assert_eq!(output.status.code(), Some(1));
        let error = String::from_utf8(output.stderr)?;
        assert!(
            error.contains("--root <DIR>"),
            "{command} failed with {error}"
        );
        assert!(!root.path().join("bin").try_exists()?);
    }
    Ok(())
}

#[test]
fn root_refused_before_build() -> Result<(), Box<dyn Error>> {
    // A private user namespace exercises the root check without elevating privileges
    let root = tempfile::tempdir()?;
    fs::write(root.path().join("Cargo.toml"), "[workspace]\n")?;
    let mut command = Command::new("unshare");
    command.args(["--user", "--map-root-user"]);
    if !Command::new("unshare")
        .args(["--user", "--map-root-user", "true"])
        .status()
        .is_ok_and(|status| status.success())
    {
        eprintln!("user namespaces unavailable");
        return Ok(());
    }
    let output = command
        .arg(env!("CARGO_BIN_EXE_xtask"))
        .current_dir(root.path())
        .env("CARGO", "false")
        .args(["install", "--root"])
        .arg(root.path())
        .output()?;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8(output.stderr)?.contains("refusing to run Cargo as root"));
    Ok(())
}
