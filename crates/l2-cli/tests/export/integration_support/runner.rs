use serde_json::Value;
use std::{
    error::Error,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};
use tempfile::TempDir;

pub const BODY: &[u8] = b"object bytes";
pub const FTP_BODY: &[u8] = b"example FTP transfer bytes\r\n";
pub type TestResult<T = ()> = Result<T, Box<dyn Error>>;

pub struct Run {
    _dir: TempDir,
    pub dest: PathBuf,
    pub output: Output,
}

impl Run {
    pub fn export_bytes(name: &str, bytes: &[u8]) -> TestResult<Self> {
        let dir = tempfile::tempdir()?;
        let capture = dir.path().join(name);
        let dest = dir.path().join("output");
        fs::write(&capture, bytes)?;
        let output = export(&capture, Some(&dest))?;
        Ok(Self {
            _dir: dir,
            dest,
            output,
        })
    }

    #[cfg(unix)]
    pub fn tshark(name: &str, bytes: &[u8], script: &str, flags: &[&str]) -> TestResult<Self> {
        let dir = tempfile::tempdir()?;
        let capture = dir.path().join(name);
        let dest = dir.path().join("output");
        let exe = install_tshark(dir.path(), script)?;
        fs::write(&capture, bytes)?;
        let output = export_with_tshark_flags(&capture, &dest, &exe, flags)?;
        Ok(Self {
            _dir: dir,
            dest,
            output,
        })
    }

    pub fn missing_tshark(name: &str, bytes: &[u8], flags: &[&str]) -> TestResult<Self> {
        let dir = tempfile::tempdir()?;
        let capture = dir.path().join(name);
        let dest = dir.path().join("output");
        let empty = dir.path().join("empty-path");
        fs::create_dir(&empty)?;
        fs::write(&capture, bytes)?;
        let output = export_with_tshark_flags(&capture, &dest, &empty, flags)?;
        Ok(Self {
            _dir: dir,
            dest,
            output,
        })
    }

    pub fn stdin(bytes: &[u8], path_dir: &Path, flags: &[&str]) -> TestResult<Self> {
        let dir = tempfile::tempdir()?;
        let dest = dir.path().join("output");
        let output = export_stdin(bytes, &dest, path_dir, flags)?;
        Ok(Self {
            _dir: dir,
            dest,
            output,
        })
    }

    pub fn assert_code(&self, expected: i32) {
        assert_eq!(
            self.output.status.code(),
            Some(expected),
            "stdout: {}\nstderr: {}\nsummary: {}\nlimitations: {}",
            String::from_utf8_lossy(&self.output.stdout),
            String::from_utf8_lossy(&self.output.stderr),
            fs::read_to_string(self.dest.join("summary.txt")).unwrap_or_default(),
            fs::read_to_string(self.dest.join("limitations.txt")).unwrap_or_default()
        );
    }

    pub fn manifest(&self) -> TestResult<Value> {
        Ok(serde_json::from_slice(&fs::read(
            self.dest.join("manifest.json"),
        )?)?)
    }

    pub fn summary(&self) -> TestResult<String> {
        Ok(fs::read_to_string(self.dest.join("summary.txt"))?)
    }

    pub fn limitations(&self) -> TestResult<String> {
        Ok(fs::read_to_string(self.dest.join("limitations.txt"))?)
    }

    pub fn artifacts(&self) -> TestResult<Vec<PathBuf>> {
        artifact_paths(&self.dest)
    }

    pub fn single_artifact(&self) -> TestResult<PathBuf> {
        let paths = self.artifacts()?;
        assert_eq!(paths.len(), 1, "expected 1 artifact, got {paths:?}");
        paths
            .into_iter()
            .next()
            .ok_or_else(|| "missing artifact".into())
    }
}

pub fn assert_manifest_u64s(manifest: &Value, expected: &[(&str, u64)]) -> TestResult {
    for (ptr, val) in expected {
        assert_eq!(manifest_u64(manifest, ptr)?, *val, "mismatch at {ptr}");
    }
    Ok(())
}

pub fn assert_contains_all(haystack: &str, needles: &[&str]) {
    for needle in needles {
        assert!(
            haystack.contains(needle),
            "missing {needle:?} in:\n{haystack}"
        );
    }
}

pub fn export_stdin(
    capture: &[u8],
    dest: &Path,
    path_dir: &Path,
    flags: &[&str],
) -> TestResult<Output> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .args(["extract", "-", "--output"])
        .arg(dest)
        .args(flags)
        .env("PATH", path_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or("stdin unavailable")?
        .write_all(capture)?;
    Ok(child.wait_with_output()?)
}

pub fn export(capture: &Path, destination: Option<&Path>) -> Result<Output, std::io::Error> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_l2solver"));
    command.arg("export").arg(capture);
    if let Some(destination) = destination {
        command.arg("--output").arg(destination);
    }
    run_with_private_xdg_directories(command)
}

pub fn run_with_private_xdg_directories(mut command: Command) -> Result<Output, std::io::Error> {
    let directories = tempfile::tempdir()?;
    let (cache_home, state_home) = (
        directories.path().join("cache"),
        directories.path().join("state"),
    );
    fs::create_dir(&cache_home)?;
    fs::create_dir(&state_home)?;
    command
        .env("XDG_CACHE_HOME", cache_home)
        .env("XDG_STATE_HOME", state_home)
        .output()
}

pub fn is_report(path: &Path) -> bool {
    path.file_name().is_some_and(|n| {
        matches!(
            n.to_str(),
            Some(
                "summary.txt"
                    | "limitations.txt"
                    | "manifest.json"
                    | "evidence.jsonl"
                    | "evidence.jsonl.gz"
            )
        )
    })
}

pub fn manifest_u64(manifest: &Value, pointer: &str) -> TestResult<u64> {
    manifest
        .pointer(pointer)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("manifest count is missing at {pointer}").into())
}

pub fn artifact_paths(directory: &Path) -> TestResult<Vec<PathBuf>> {
    Ok(fs::read_dir(directory)?
        .map(|e| e.map(|e| e.path()))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|p| !is_report(p))
        .collect())
}

pub fn export_with_tshark(
    capture: &Path,
    destination: &Path,
    executable_directory: &Path,
) -> Result<Output, std::io::Error> {
    export_with_tshark_flags(capture, destination, executable_directory, &[])
}

pub fn export_with_tshark_flags(
    capture: &Path,
    destination: &Path,
    executable_directory: &Path,
    flags: &[&str],
) -> Result<Output, std::io::Error> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_l2solver"));
    command
        .arg("export")
        .arg(capture)
        .arg("--output")
        .arg(destination)
        .args(flags)
        .env("PATH", executable_directory);
    run_with_private_xdg_directories(command)
}

#[cfg(unix)]
pub fn find_program(name: &str) -> TestResult<PathBuf> {
    let search_path = std::env::var_os("PATH").ok_or("PATH is unavailable")?;
    for dir in std::env::split_paths(&search_path) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Ok(candidate.canonicalize()?);
        }
    }
    Err(format!("required test program is unavailable: {name}").into())
}

#[cfg(unix)]
pub fn shell_quote(path: &Path) -> String {
    format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
}

#[cfg(unix)]
pub fn install_tshark(directory: &Path, export: &str) -> TestResult<PathBuf> {
    install_tshark_for_protocol(directory, &["http", "ftp-data"], "http", export)
}

#[cfg(unix)]
pub fn install_tshark_for_protocol(
    directory: &Path,
    protocols: &[&str],
    export_protocol: &str,
    export: &str,
) -> TestResult<PathBuf> {
    use std::os::unix::fs::PermissionsExt;

    if protocols.is_empty()
        || !protocols.contains(&export_protocol)
        || protocols
            .iter()
            .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    {
        return Err("fake TShark protocol types must be safe listed names".into());
    }
    let type_list = protocols
        .iter()
        .map(|p| format!("'     {p}'"))
        .collect::<Vec<_>>()
        .join(" ");
    let exe_dir = directory.join("fake-bin");
    fs::create_dir(&exe_dir)?;
    let exe = exe_dir.join("tshark");
    let script = r#"#!/bin/sh
set -eu
if [ "$1" = -n ] && [ "$2" = -v ]; then printf '%s\n' 'TShark (Wireshark) 4.6.10'; exit 0; fi
if [ "$1" = -G ] && [ "$2" = currentprefs ]; then while IFS= read -r line; do printf '%s\n' "$line"; done < "$WIRESHARK_CONFIG_DIR/profiles/$5/preferences"; exit 0; fi
for argument in "$@"; do if [ "$argument" = help ]; then printf '%s\n' 'The available export object types for the "--export-objects" option are:' __TYPE_LIST__; exit 0; fi; done
capture_file=; destination=; read_capture=0
for argument in "$@"; do
  if [ "$read_capture" -eq 1 ]; then capture_file=$argument; read_capture=0; continue; fi
  case "$argument" in -r) read_capture=1 ;; esac
done
case "$capture_file" in /work/capture.bin) ;; *) exit 67 ;; esac
[ -f "$capture_file" ] && [ ! -L "$capture_file" ] || exit 68
for argument in "$@"; do
  case "$argument" in __EXPORT_PROTOCOL__,*) destination="${argument#__EXPORT_PROTOCOL__,}"; [ -d "$destination" ] || exit 69; __EXPORT__ ;; esac
done
exit 0
"#
    .replace("__TYPE_LIST__", &type_list)
    .replace("__EXPORT_PROTOCOL__", export_protocol)
    .replace("__EXPORT__", export);
    fs::write(&exe, script)?;
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o700))?;
    Ok(exe_dir)
}
