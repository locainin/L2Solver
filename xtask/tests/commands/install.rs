use std::{
    collections::BTreeMap,
    error::Error,
    ffi::OsString,
    fs,
    io::Cursor,
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use super::{
    build_specification, collect_artifacts, expected_binaries, install_binaries,
    resolve_bin_directory, uninstall_binaries,
};

#[test]
fn build_spec_uses_locked_release_and_full_features() -> Result<(), Box<dyn Error>> {
    let spec = build_specification(OsString::from("cargo"));
    let args = spec
        .arguments()
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect::<Vec<_>>();

    assert_eq!(spec.program(), "cargo");
    assert_eq!(args.first().map(String::as_str), Some("build"));
    assert!(args.iter().any(|arg| arg == "--release"));
    assert!(args.iter().any(|arg| arg == "--locked"));
    assert!(args.iter().any(|arg| arg == "--no-default-features"));
    assert!(
        args.iter()
            .any(|arg| arg == "--message-format=json-render-diagnostics")
    );

    let features_index = args
        .iter()
        .position(|arg| arg == "--features")
        .ok_or("build specification must pass --features")?;
    let features = args
        .get(features_index + 1)
        .ok_or("--features must have a value")?;
    for required in [
        "l2-cli/workbench",
        "l2-cli/image-analysis",
        "l2-cli/playbook",
    ] {
        assert!(features.contains(required), "missing feature {required}");
    }
    if cfg!(target_os = "linux") {
        for required in ["l2-cli/live", "l2-cli/daemon", "l2-helper/live"] {
            assert!(features.contains(required), "missing feature {required}");
        }
    }
    for binary in expected_binaries() {
        assert!(
            args.windows(2).any(|pair| {
                pair.first().map(String::as_str) == Some("--bin")
                    && pair.get(1).map(String::as_str) == Some(*binary)
            }),
            "missing --bin {binary}"
        );
    }
    Ok(())
}

#[test]
fn resolves_destination_from_root_cargo_home_or_home() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        resolve_bin_directory(
            Some(Path::new("/opt/l2")),
            Some(&OsString::from("/ignored/cargo")),
            Some(&OsString::from("/ignored/home")),
        )?,
        PathBuf::from("/opt/l2/bin")
    );
    assert_eq!(
        resolve_bin_directory(
            None,
            Some(&OsString::from("/custom/cargo")),
            Some(&OsString::from("/ignored/home")),
        )?,
        PathBuf::from("/custom/cargo/bin")
    );
    assert_eq!(
        resolve_bin_directory(
            None,
            Some(&OsString::new()),
            Some(&OsString::from("/home/tester")),
        )?,
        PathBuf::from("/home/tester/.cargo/bin")
    );
    assert!(resolve_bin_directory(None, None, None).is_err());
    Ok(())
}

#[test]
fn parses_compiler_artifact_messages_and_detects_missing_binaries() -> Result<(), Box<dyn Error>> {
    let stream = concat!(
        "{\"reason\":\"build-script-executed\"}\n",
        "{\"reason\":\"compiler-artifact\",\"target\":{\"name\":\"l2solver\"},\"executable\":\"/tmp/target/release/l2solver\"}\n",
        "{\"reason\":\"compiler-artifact\",\"target\":{\"name\":\"unrelated\"},\"executable\":\"/tmp/target/release/unrelated\"}\n",
        "{\"reason\":\"compiler-artifact\",\"target\":{\"name\":\"l2-capture-helper\"},\"executable\":\"/tmp/target/release/l2-capture-helper\"}\n"
    );
    let artifacts = collect_artifacts(Cursor::new(stream), &["l2solver", "l2-capture-helper"])?;
    assert_eq!(
        artifacts.get("l2solver"),
        Some(&PathBuf::from("/tmp/target/release/l2solver"))
    );
    assert_eq!(
        artifacts.get("l2-capture-helper"),
        Some(&PathBuf::from("/tmp/target/release/l2-capture-helper"))
    );
    assert_eq!(artifacts.len(), 2);

    let missing = collect_artifacts(Cursor::new(stream), &["l2solver", "l2solver-active"]);
    assert!(missing.is_err());
    Ok(())
}

#[test]
fn installs_and_replaces_binaries_atomically_without_temp_files() -> Result<(), Box<dyn Error>> {
    let base = std::env::temp_dir().join(format!("l2solver-xtask-install-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let source_dir = base.join("src");
    let bin_dir = base.join("root/bin");
    fs::create_dir_all(&source_dir)?;
    fs::create_dir_all(&bin_dir)?;

    let source = source_dir.join("l2solver");
    fs::write(&source, b"new-binary-bytes")?;
    fs::write(bin_dir.join("l2solver"), b"old-binary-bytes")?;

    let mut artifacts = BTreeMap::new();
    artifacts.insert(String::from("l2solver"), source);

    let installed = install_binaries(&bin_dir, &artifacts)?;
    assert_eq!(installed, vec![bin_dir.join("l2solver")]);
    assert_eq!(fs::read(bin_dir.join("l2solver"))?, b"new-binary-bytes");

    #[cfg(unix)]
    {
        let mode = fs::metadata(bin_dir.join("l2solver"))?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
    }

    let mut entries = Vec::new();
    for entry in fs::read_dir(&bin_dir)? {
        entries.push(entry?.file_name());
    }
    assert_eq!(entries, vec![OsString::from("l2solver")]);

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn uninstalls_only_known_binaries_and_ignores_missing_entries() -> Result<(), Box<dyn Error>> {
    let base =
        std::env::temp_dir().join(format!("l2solver-xtask-uninstall-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let bin_dir = base.join("bin");
    fs::create_dir_all(&bin_dir)?;

    fs::write(bin_dir.join("l2solver"), b"bin")?;
    fs::write(bin_dir.join("l2-capture-helper"), b"helper")?;
    fs::write(bin_dir.join("keep-me"), b"unrelated")?;

    let removed = uninstall_binaries(&bin_dir, &["l2solver", "l2-capture-helper", "missing"])?;
    assert_eq!(
        removed,
        vec![bin_dir.join("l2solver"), bin_dir.join("l2-capture-helper")]
    );
    assert!(!bin_dir.join("l2solver").exists());
    assert!(!bin_dir.join("l2-capture-helper").exists());
    assert!(bin_dir.join("keep-me").exists());

    // Repeating uninstall is a clean no-op
    let second = uninstall_binaries(&bin_dir, &["l2solver", "l2-capture-helper"])?;
    assert_eq!(second, Vec::<PathBuf>::new());

    let _ = fs::remove_dir_all(&base);
    Ok(())
}
