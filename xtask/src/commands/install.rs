//! Build and install the complete `L2Solver` CLI and helpers in one Cargo pass

use std::{
    collections::BTreeMap,
    env,
    ffi::{OsStr, OsString},
    fs::{self, OpenOptions},
    io::{self, BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use serde_json::Value;

use crate::process::CommandSpec;

#[cfg(target_os = "linux")]
const PACKAGES: &[&str] = &["l2-cli", "l2-helper", "l2-active-cli", "l2-active-linux"];
#[cfg(not(target_os = "linux"))]
const PACKAGES: &[&str] = &["l2-cli"];

#[cfg(target_os = "linux")]
const FEATURES: &str = "l2-cli/workbench,l2-cli/image-analysis,l2-cli/live,l2-cli/playbook,l2-cli/daemon,l2-helper/live";
#[cfg(not(target_os = "linux"))]
const FEATURES: &str = "l2-cli/workbench,l2-cli/image-analysis,l2-cli/playbook";

#[cfg(target_os = "linux")]
const BINARIES: &[&str] = &[
    "l2solver",
    "l2-capture-helper",
    "l2solver-active",
    "l2solver-active-helper",
];
#[cfg(not(target_os = "linux"))]
const BINARIES: &[&str] = &["l2solver"];

pub(super) fn run(
    root: &Path,
    install_root: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    reject_root_user()?;
    let bin_dir = resolve_bin_directory(
        install_root,
        env::var_os("CARGO_HOME").as_ref(),
        env::var_os("HOME").as_ref(),
    )?;
    let cargo = env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"));
    let spec = build_specification(cargo);
    let artifacts = build_release(root, &spec, expected_binaries())?;
    let installed = install_binaries(&bin_dir, &artifacts)?;
    for path in &installed {
        println!("installed {}", path.display());
    }
    if !is_on_path(&bin_dir, env::var_os("PATH").as_deref()) {
        println!(
            "note: add {} to your PATH to invoke l2solver directly",
            bin_dir.display()
        );
    }
    Ok(())
}

pub(super) fn uninstall(install_root: Option<&Path>) -> Result<(), Box<dyn std::error::Error>> {
    let bin_dir = resolve_bin_directory(
        install_root,
        env::var_os("CARGO_HOME").as_ref(),
        env::var_os("HOME").as_ref(),
    )?;
    let removed = uninstall_binaries(&bin_dir, expected_binaries())?;
    if removed.is_empty() {
        println!("no L2Solver binaries found in {}", bin_dir.display());
    } else {
        for path in &removed {
            println!("removed {}", path.display());
        }
    }
    Ok(())
}

const fn expected_binaries() -> &'static [&'static str] {
    BINARIES
}

fn reject_root_user() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        if fs::metadata("/proc/self").is_ok_and(|meta| meta.uid() == 0) {
            return Err(
                "refusing to run Cargo as root; run cargo xtask install as a regular user".into(),
            );
        }
    }
    Ok(())
}

fn build_specification(cargo: OsString) -> CommandSpec {
    let mut spec = CommandSpec::new(cargo).args(["build", "--release", "--locked"]);
    for package in PACKAGES {
        spec = spec.args(["--package", package]);
    }
    spec = spec.args([
        "--no-default-features",
        "--features",
        FEATURES,
        "--message-format=json-render-diagnostics",
    ]);
    for binary in BINARIES {
        spec = spec.args(["--bin", binary]);
    }
    spec
}

fn resolve_bin_directory(
    install_root: Option<&Path>,
    cargo_home: Option<&OsString>,
    home: Option<&OsString>,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Some(root) = install_root {
        if root.as_os_str().is_empty() {
            return Err("installation root cannot be empty".into());
        }
        return Ok(root.join("bin"));
    }
    if let Some(cargo_home) = cargo_home.filter(|value| !value.is_empty()) {
        return Ok(PathBuf::from(cargo_home).join("bin"));
    }
    if let Some(home) = home.filter(|value| !value.is_empty()) {
        return Ok(PathBuf::from(home).join(".cargo").join("bin"));
    }
    Err(
        "could not determine install destination; set CARGO_HOME or HOME, or pass --root <DIR>"
            .into(),
    )
}

fn build_release(
    workspace_root: &Path,
    spec: &CommandSpec,
    expected: &[&str],
) -> Result<BTreeMap<String, PathBuf>, Box<dyn std::error::Error>> {
    // Allow Cargo network access when needed on fresh checkouts and stream diagnostics live
    let mut child = Command::new(spec.program())
        .args(spec.arguments())
        .current_dir(workspace_root)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or("could not capture Cargo artifact stream")?;
    let artifacts = collect_artifacts(BufReader::new(stdout), expected);
    let status = child.wait()?;
    if !status.success() {
        return Err(format!("locked release build failed ({status})").into());
    }
    artifacts
}

fn collect_artifacts<R: BufRead>(
    reader: R,
    expected: &[&str],
) -> Result<BTreeMap<String, PathBuf>, Box<dyn std::error::Error>> {
    let mut artifacts = BTreeMap::new();
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let message: Value = serde_json::from_str(&line)?;
        if message.get("reason").and_then(Value::as_str) != Some("compiler-artifact") {
            continue;
        }
        let Some(executable) = message.get("executable").and_then(Value::as_str) else {
            continue;
        };
        let Some(name) = message
            .get("target")
            .and_then(|target| target.get("name"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        if expected.contains(&name) {
            artifacts.insert(name.to_owned(), PathBuf::from(executable));
        }
    }
    let missing = expected
        .iter()
        .copied()
        .filter(|name| !artifacts.contains_key(*name))
        .collect::<Vec<_>>();
    if !missing.is_empty() {
        return Err(format!(
            "Cargo did not produce all expected executables: {}",
            missing.join(", ")
        )
        .into());
    }
    Ok(artifacts)
}

fn install_binaries(
    bin_dir: &Path,
    artifacts: &BTreeMap<String, PathBuf>,
) -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    fs::create_dir_all(bin_dir)?;
    let mut installed = Vec::with_capacity(artifacts.len());
    for (index, (name, source)) in artifacts.iter().enumerate() {
        let destination = bin_dir.join(name);
        atomic_copy_executable(source, &destination, name, index)?;
        installed.push(destination);
    }
    Ok(installed)
}

fn uninstall_binaries(
    bin_dir: &Path,
    names: &[&str],
) -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    let mut removed = Vec::new();
    for name in names {
        let path = bin_dir.join(name);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_dir() => {
                return Err(format!("refusing to remove directory {}", path.display()).into());
            }
            Ok(_) => {
                fs::remove_file(&path)?;
                removed.push(path);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(removed)
}

fn atomic_copy_executable(
    source: &Path,
    destination: &Path,
    name: &str,
    index: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let parent = destination
        .parent()
        .ok_or("installation destination has no parent directory")?;
    let (staged_path, mut staged_file) = create_staged_file(parent, name, index)?;
    let copy_result = (|| -> io::Result<()> {
        let mut reader = fs::File::open(source)?;
        io::copy(&mut reader, &mut staged_file)?;
        #[cfg(unix)]
        staged_file.set_permissions(fs::Permissions::from_mode(0o755))?;
        staged_file.sync_all()?;
        Ok(())
    })();
    drop(staged_file);
    if let Err(error) = copy_result {
        let _ = fs::remove_file(&staged_path);
        return Err(error.into());
    }
    // Atomic rename avoids ETXTBSY when replacing an executable that is currently running
    if let Err(error) = fs::rename(&staged_path, destination) {
        let _ = fs::remove_file(&staged_path);
        return Err(error.into());
    }
    Ok(())
}

fn create_staged_file(
    parent: &Path,
    name: &str,
    index: usize,
) -> Result<(PathBuf, fs::File), io::Error> {
    let process = std::process::id();
    for attempt in 0..1_024_u32 {
        let candidate = parent.join(format!(
            ".{name}.l2solver-install-{process}-{index}-{attempt}.tmp"
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => return Ok((candidate, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a temporary staging file in destination directory",
    ))
}

fn is_on_path(bin_dir: &Path, path_env: Option<&OsStr>) -> bool {
    let Some(path_env) = path_env else {
        return false;
    };
    let canonical = fs::canonicalize(bin_dir).ok();
    env::split_paths(path_env).any(|entry| {
        entry == bin_dir
            || canonical
                .as_ref()
                .is_some_and(|target| fs::canonicalize(&entry).ok().as_ref() == Some(target))
    })
}

#[cfg(test)]
#[path = "../../tests/commands/install.rs"]
mod tests;
