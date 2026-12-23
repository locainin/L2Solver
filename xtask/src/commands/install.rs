//! Build and install the complete `L2Solver` CLI and helpers in one Cargo pass

use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    error::Error,
    ffi::{OsStr, OsString},
    fs,
    io::{self, BufRead, BufReader, Write},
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

const MARKER_NAME: &str = ".l2solver-installed";

pub(super) fn run(root: &Path, install_root: Option<&Path>) -> Result<(), Box<dyn Error>> {
    reject_root_user()?;
    let bin_dir = resolve_bin_directory(
        install_root,
        env::var_os("CARGO_HOME").as_ref(),
        env::var_os("HOME").as_ref(),
    )?;
    let cargo = env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"));
    let spec = build_specification(cargo);
    let artifacts = build_release(root, &spec, BINARIES)?;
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

pub(super) fn uninstall(install_root: Option<&Path>) -> Result<(), Box<dyn Error>> {
    let bin_dir = resolve_bin_directory(
        install_root,
        env::var_os("CARGO_HOME").as_ref(),
        env::var_os("HOME").as_ref(),
    )?;
    let filenames = installed_filenames(BINARIES, env::consts::EXE_SUFFIX);
    let known = filenames.iter().map(String::as_str).collect::<Vec<_>>();
    let removed = uninstall_binaries(&bin_dir, &known)?;
    if removed.is_empty() {
        println!("no L2Solver binaries found in {}", bin_dir.display());
    } else {
        for path in &removed {
            println!("removed {}", path.display());
        }
    }
    Ok(())
}

fn installed_filename(target: &str, exe_suffix: &str) -> String {
    format!("{target}{exe_suffix}")
}

fn installed_filenames(targets: &[&str], exe_suffix: &str) -> Vec<String> {
    targets
        .iter()
        .map(|target| installed_filename(target, exe_suffix))
        .collect()
}

fn reject_root_user() -> Result<(), Box<dyn Error>> {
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
) -> Result<PathBuf, Box<dyn Error>> {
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
) -> Result<BTreeMap<String, PathBuf>, Box<dyn Error>> {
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
) -> Result<BTreeMap<String, PathBuf>, Box<dyn Error>> {
    collect_artifacts_with_suffix(reader, expected, env::consts::EXE_SUFFIX)
}

fn collect_artifacts_with_suffix<R: BufRead>(
    reader: R,
    expected: &[&str],
    exe_suffix: &str,
) -> Result<BTreeMap<String, PathBuf>, Box<dyn Error>> {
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
            artifacts.insert(
                installed_filename(name, exe_suffix),
                PathBuf::from(executable),
            );
        }
    }
    let missing = expected
        .iter()
        .copied()
        .filter(|name| !artifacts.contains_key(&installed_filename(name, exe_suffix)))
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
) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    fs::create_dir_all(bin_dir)
        .map_err(|error| format!("could not create {}: {error}", bin_dir.display()))?;
    let names = artifacts.keys().map(String::as_str).collect::<Vec<_>>();
    let owned = read_marker(bin_dir, &names)?;

    // Validate all sources and destinations before modifying anything
    let mut existed = BTreeMap::new();
    for (name, source) in artifacts {
        let meta = fs::metadata(source)
            .map_err(|error| format!("could not read {}: {error}", source.display()))?;
        if !meta.is_file() {
            return Err(format!("{} is not a regular file", source.display()).into());
        }
        let destination = bin_dir.join(name);
        existed.insert(
            name.clone(),
            check_owned(&destination, owned.contains(name), "overwrite")?,
        );
    }

    // Keep staged files on the destination filesystem and clean up on any early return
    let staging = tempfile::tempdir_in(bin_dir)
        .map_err(|error| format!("could not stage in {}: {error}", bin_dir.display()))?;
    let staged_marker = staging.path().join(MARKER_NAME);
    let mut marker = fs::File::create_new(&staged_marker)
        .map_err(|error| format!("could not create {}: {error}", staged_marker.display()))?;
    let mut staged = Vec::with_capacity(artifacts.len());
    for (name, source) in artifacts {
        let path = staging.path().join(name);
        stage_file(source, &path)?;
        writeln!(marker, "{name}")
            .map_err(|error| format!("could not write {}: {error}", staged_marker.display()))?;
        staged.push((name.clone(), bin_dir.join(name), path));
    }
    marker
        .sync_all()
        .map_err(|error| format!("could not sync {}: {error}", staged_marker.display()))?;
    drop(marker);
    publish_staged(bin_dir, &staged, &existed, &staged_marker)
}

fn uninstall_binaries(bin_dir: &Path, known: &[&str]) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let owned = read_marker(bin_dir, known)?;
    if owned.is_empty() {
        for name in known {
            check_owned(&bin_dir.join(name), false, "remove")?;
        }
        return Ok(Vec::new());
    }

    // Only the validated names in the marker belong to this installation
    let mut targets = Vec::new();
    for name in &owned {
        let path = bin_dir.join(name);
        if check_owned(&path, true, "remove")? {
            targets.push((name, path));
        }
    }

    let mut backups = Vec::with_capacity(targets.len());
    let result = (|| -> Result<(), Box<dyn Error>> {
        for (index, (name, path)) in targets.iter().enumerate() {
            let backup = temp_path(bin_dir, name, "rm", index)?;
            fs::rename(path, &backup)
                .map_err(|error| format!("could not remove {}: {error}", path.display()))?;
            backups.push((path.clone(), backup));
        }
        let marker = bin_dir.join(MARKER_NAME);
        fs::remove_file(&marker)
            .map_err(|error| format!("could not remove {}: {error}", marker.display()))?;
        Ok(())
    })();

    if let Err(error) = result {
        for (original, backup) in backups.iter().rev() {
            let _ = fs::rename(backup, original);
        }
        return Err(error);
    }
    let mut removed = Vec::with_capacity(backups.len());
    for (original, backup) in backups {
        let _ = fs::remove_file(&backup);
        removed.push(original);
    }
    Ok(removed)
}

fn check_owned(path: &Path, managed: bool, action: &str) -> Result<bool, Box<dyn Error>> {
    let Some(meta) = metadata_if_present(path)? else {
        return Ok(false);
    };
    if !meta.is_file() {
        return Err(format!("refusing to {action} non-regular path {}", path.display()).into());
    }
    if !managed {
        return Err(format!("refusing to {action} unmanaged file {}", path.display()).into());
    }
    Ok(true)
}

fn stage_file(source: &Path, path: &Path) -> Result<(), Box<dyn Error>> {
    let mut src = fs::File::open(source)
        .map_err(|error| format!("could not open {}: {error}", source.display()))?;
    let mut dest = fs::File::create_new(path)
        .map_err(|error| format!("could not stage {}: {error}", path.display()))?;
    io::copy(&mut src, &mut dest).map_err(|error| {
        format!(
            "could not copy {} to {}: {error}",
            source.display(),
            path.display()
        )
    })?;
    #[cfg(unix)]
    dest.set_permissions(fs::Permissions::from_mode(0o755))
        .map_err(|error| format!("could not chmod {}: {error}", path.display()))?;
    dest.sync_all()
        .map_err(|error| format!("could not sync {}: {error}", path.display()))?;
    Ok(())
}

fn publish_staged(
    bin_dir: &Path,
    staged: &[(String, PathBuf, PathBuf)],
    existed: &BTreeMap<String, bool>,
    staged_marker: &Path,
) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let mut backups = Vec::new();
    let mut created = Vec::new();
    let mut installed = Vec::with_capacity(staged.len());

    let commit = (|| -> Result<(), Box<dyn Error>> {
        for (index, (name, destination, staged_path)) in staged.iter().enumerate() {
            if existed.get(name).copied().unwrap_or(false) {
                let backup = temp_path(bin_dir, name, "bak", index)?;
                fs::rename(destination, &backup).map_err(|error| {
                    format!("could not back up {}: {error}", destination.display())
                })?;
                backups.push((destination.clone(), backup));
            } else {
                created.push(destination.clone());
            }
            // Atomic rename avoids ETXTBSY when replacing an executable that is currently running
            fs::rename(staged_path, destination)
                .map_err(|error| format!("could not install {}: {error}", destination.display()))?;
            installed.push(destination.clone());
        }
        let marker = bin_dir.join(MARKER_NAME);
        fs::rename(staged_marker, &marker)
            .map_err(|error| format!("could not write {}: {error}", marker.display()))?;
        Ok(())
    })();

    if let Err(error) = commit {
        for path in &created {
            let _ = fs::remove_file(path);
        }
        for (destination, backup) in backups.iter().rev() {
            let _ = fs::rename(backup, destination);
        }
        return Err(error);
    }
    for (_, backup) in &backups {
        let _ = fs::remove_file(backup);
    }
    Ok(installed)
}

fn read_marker(bin_dir: &Path, known: &[&str]) -> Result<BTreeSet<String>, Box<dyn Error>> {
    let path = bin_dir.join(MARKER_NAME);
    let Some(meta) = metadata_if_present(&path)? else {
        return Ok(BTreeSet::new());
    };
    let invalid = || format!("invalid installation marker {}", path.display());
    if !meta.is_file() {
        return Err(invalid().into());
    }
    // At most one line per known executable
    let max_bytes: u64 = known.iter().map(|name| name.len() as u64 + 1).sum();
    if meta.len() > max_bytes {
        return Err(format!("installation marker {} is too large", path.display()).into());
    }
    let text = fs::read_to_string(&path)
        .map_err(|error| format!("could not read {}: {error}", path.display()))?;
    let mut files = BTreeSet::new();
    for name in text.lines() {
        if !known.contains(&name) || !files.insert(name.to_owned()) {
            return Err(invalid().into());
        }
    }
    if files.is_empty() {
        return Err(invalid().into());
    }
    Ok(files)
}

fn metadata_if_present(path: &Path) -> Result<Option<fs::Metadata>, Box<dyn Error>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("could not inspect {}: {error}", path.display()).into()),
    }
}

fn temp_path(
    parent: &Path,
    name: &str,
    tag: &str,
    index: usize,
) -> Result<PathBuf, Box<dyn Error>> {
    let process = std::process::id();
    for attempt in 0..1_024_u32 {
        let candidate = parent.join(format!(
            ".{name}.l2solver-{tag}-{process}-{index}-{attempt}.tmp"
        ));
        if metadata_if_present(&candidate)?.is_none() {
            return Ok(candidate);
        }
    }
    Err(format!(
        "could not allocate a temporary path in {}",
        parent.display()
    )
    .into())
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
