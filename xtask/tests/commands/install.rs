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
    BINARIES, MARKER_NAME, build_specification, collect_artifacts, collect_artifacts_with_suffix,
    install_binaries, installed_filenames, resolve_bin_directory, uninstall_binaries,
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
    for binary in BINARIES {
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
    // An explicit empty root must never silently redirect an install to the default location
    let fallback = OsString::from("fallback");
    assert!(resolve_bin_directory(Some(Path::new("")), Some(&fallback), None).is_err());
    assert!(resolve_bin_directory(None, None, Some(&OsString::new())).is_err());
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
        "  \n",
        "{\"reason\":\"build-script-executed\"}\n",
        "{\"reason\":\"compiler-artifact\",\"target\":{\"name\":\"l2solver\"},\"executable\":null}\n",
        "{\"reason\":\"compiler-artifact\",\"executable\":\"other\"}\n",
        "{\"reason\":\"compiler-artifact\",\"target\":{\"name\":\"l2solver\"},\"executable\":\"/tmp/target/release/l2solver\"}\n",
        "{\"reason\":\"compiler-artifact\",\"target\":{\"name\":\"unrelated\"},\"executable\":\"/tmp/target/release/unrelated\"}\n",
        "{\"reason\":\"compiler-artifact\",\"target\":{\"name\":\"l2-capture-helper\"},\"executable\":\"/tmp/target/release/l2-capture-helper\"}\n"
    );
    let artifacts = collect_artifacts(Cursor::new(stream), &["l2solver", "l2-capture-helper"])?;
    let suffix = std::env::consts::EXE_SUFFIX;
    assert_eq!(
        artifacts.get(&format!("l2solver{suffix}")),
        Some(&PathBuf::from("/tmp/target/release/l2solver"))
    );
    assert_eq!(
        artifacts.get(&format!("l2-capture-helper{suffix}")),
        Some(&PathBuf::from("/tmp/target/release/l2-capture-helper"))
    );
    assert_eq!(artifacts.len(), 2);

    let missing = collect_artifacts(Cursor::new(stream), &["l2solver", "l2solver-active"]);
    assert!(missing.is_err());
    Ok(())
}

#[test]
fn installs_upgrades_and_uninstalls_managed_binaries_cleanly() -> Result<(), Box<dyn Error>> {
    let base = tempfile::tempdir()?;
    let source_dir = base.path().join("src");
    let bin_dir = base.path().join("root/bin");
    fs::create_dir_all(&source_dir)?;
    fs::create_dir_all(&bin_dir)?;

    let v1_cli = source_dir.join("l2solver-v1");
    let v1_helper = source_dir.join("helper-v1");
    fs::write(&v1_cli, b"cli-v1")?;
    fs::write(&v1_helper, b"helper-v1")?;
    fs::write(bin_dir.join("keep-me"), b"unrelated")?;

    let mut v1 = BTreeMap::new();
    v1.insert(String::from("l2solver"), v1_cli);
    v1.insert(String::from("l2-capture-helper"), v1_helper);

    install_binaries(&bin_dir, &v1)?;
    assert_eq!(fs::read(bin_dir.join("l2solver"))?, b"cli-v1");
    assert_eq!(
        fs::read_to_string(bin_dir.join(MARKER_NAME))?,
        "l2-capture-helper\nl2solver\n"
    );

    #[cfg(unix)]
    {
        let mode = fs::metadata(bin_dir.join("l2solver"))?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
    }

    let v2_cli = source_dir.join("l2solver-v2");
    let v2_helper = source_dir.join("helper-v2");
    fs::write(&v2_cli, b"cli-v2")?;
    fs::write(&v2_helper, b"helper-v2")?;
    let mut v2 = BTreeMap::new();
    v2.insert(String::from("l2solver"), v2_cli);
    v2.insert(String::from("l2-capture-helper"), v2_helper);

    // Managed names remain eligible for replacement even if their contents changed
    fs::write(bin_dir.join("l2solver"), b"local rebuild")?;
    install_binaries(&bin_dir, &v2)?;
    assert_eq!(fs::read(bin_dir.join("l2solver"))?, b"cli-v2");
    assert_eq!(fs::read(bin_dir.join("l2-capture-helper"))?, b"helper-v2");

    fs::write(bin_dir.join("l2solver"), b"another build")?;
    let removed = uninstall_binaries(&bin_dir, &["l2solver", "l2-capture-helper"])?;
    assert_eq!(
        removed,
        vec![bin_dir.join("l2-capture-helper"), bin_dir.join("l2solver")]
    );
    assert!(!bin_dir.join("l2solver").exists());
    assert!(!bin_dir.join("l2-capture-helper").exists());
    assert!(!bin_dir.join(MARKER_NAME).exists());
    assert!(bin_dir.join("keep-me").exists());

    // Repeating uninstall is a clean no-op
    let second = uninstall_binaries(&bin_dir, &["l2solver", "l2-capture-helper"])?;
    assert_eq!(second, Vec::<PathBuf>::new());

    Ok(())
}

#[test]
fn install_preserves_unmanaged_files() -> Result<(), Box<dyn Error>> {
    let base = tempfile::tempdir()?;
    let source_dir = base.path().join("src");
    let bin_dir = base.path().join("bin");
    fs::create_dir_all(&source_dir)?;
    fs::create_dir_all(&bin_dir)?;

    fs::write(bin_dir.join("l2solver"), b"#!/bin/sh\necho custom\n")?;
    let source = source_dir.join("l2solver");
    fs::write(&source, b"new-binary")?;

    let mut artifacts = BTreeMap::new();
    artifacts.insert(String::from("l2solver"), source);

    let Err(error) = install_binaries(&bin_dir, &artifacts) else {
        return Err("expected unmanaged file to block install".into());
    };
    assert!(
        error.to_string().contains("unmanaged"),
        "unexpected error: {error}"
    );
    assert_eq!(
        fs::read(bin_dir.join("l2solver"))?,
        b"#!/bin/sh\necho custom\n"
    );
    assert!(!bin_dir.join(MARKER_NAME).exists());

    Ok(())
}

#[test]
fn uninstall_preserves_unmanaged_files() -> Result<(), Box<dyn Error>> {
    let base = tempfile::tempdir()?;
    let bin_dir = base.path().join("bin");
    fs::create_dir_all(&bin_dir)?;

    fs::write(bin_dir.join("l2solver"), b"manual-install")?;
    let Err(error) = uninstall_binaries(&bin_dir, &["l2solver"]) else {
        return Err("expected unmanaged file to block uninstall".into());
    };
    assert!(
        error.to_string().contains("unmanaged"),
        "unexpected error: {error}"
    );
    assert_eq!(fs::read(bin_dir.join("l2solver"))?, b"manual-install");

    Ok(())
}

#[test]
fn failed_install_preserves_previous_release() -> Result<(), Box<dyn Error>> {
    let base = tempfile::tempdir()?;
    let source_dir = base.path().join("src");
    let bin_dir = base.path().join("bin");
    fs::create_dir_all(&source_dir)?;
    fs::create_dir_all(&bin_dir)?;

    let v1_helper = source_dir.join("helper-v1");
    let v1_cli = source_dir.join("cli-v1");
    fs::write(&v1_helper, b"helper-v1")?;
    fs::write(&v1_cli, b"cli-v1")?;
    let mut v1 = BTreeMap::new();
    v1.insert(String::from("l2-capture-helper"), v1_helper);
    v1.insert(String::from("l2solver"), v1_cli);
    install_binaries(&bin_dir, &v1)?;

    // Second artifact is missing; neither binary may be updated
    let v2_helper = source_dir.join("helper-v2");
    fs::write(&v2_helper, b"helper-v2")?;
    let missing_cli = source_dir.join("missing-cli-v2");
    let mut v2 = BTreeMap::new();
    v2.insert(String::from("l2-capture-helper"), v2_helper);
    v2.insert(String::from("l2solver"), missing_cli);

    assert!(install_binaries(&bin_dir, &v2).is_err());
    assert_eq!(fs::read(bin_dir.join("l2-capture-helper"))?, b"helper-v1");
    assert_eq!(fs::read(bin_dir.join("l2solver"))?, b"cli-v1");

    let mut names = Vec::new();
    for entry in fs::read_dir(&bin_dir)? {
        names.push(entry?.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    assert_eq!(names, vec![MARKER_NAME, "l2-capture-helper", "l2solver"]);

    Ok(())
}

#[test]
fn failed_uninstall_preserves_existing_installation() -> Result<(), Box<dyn Error>> {
    let base = tempfile::tempdir()?;
    let source_dir = base.path().join("src");
    let bin_dir = base.path().join("bin");
    fs::create_dir_all(&source_dir)?;
    fs::create_dir_all(&bin_dir)?;

    let src_helper = source_dir.join("helper");
    let src_cli = source_dir.join("cli");
    fs::write(&src_helper, b"helper-v1")?;
    fs::write(&src_cli, b"cli-v1")?;
    let mut artifacts = BTreeMap::new();
    artifacts.insert(String::from("l2-capture-helper"), src_helper);
    artifacts.insert(String::from("l2solver"), src_cli);
    install_binaries(&bin_dir, &artifacts)?;

    // Replace second binary with a directory collision; first binary and marker must survive
    fs::remove_file(bin_dir.join("l2solver"))?;
    fs::create_dir(bin_dir.join("l2solver"))?;

    let Err(error) = uninstall_binaries(&bin_dir, &["l2-capture-helper", "l2solver"]) else {
        return Err("expected directory collision to abort uninstall".into());
    };
    assert!(
        error
            .to_string()
            .contains(&bin_dir.join("l2solver").display().to_string()),
        "error should include colliding path: {error}"
    );
    assert_eq!(fs::read(bin_dir.join("l2-capture-helper"))?, b"helper-v1");
    assert!(bin_dir.join(MARKER_NAME).is_file());

    Ok(())
}

#[test]
fn install_failure_reports_affected_path() -> Result<(), Box<dyn Error>> {
    let base = tempfile::tempdir()?;
    let bin_dir = base.path().join("bin");
    fs::create_dir_all(&bin_dir)?;

    let missing = base.path().join("missing/l2solver");
    let mut artifacts = BTreeMap::new();
    artifacts.insert(String::from("l2solver"), missing.clone());

    let Err(error) = install_binaries(&bin_dir, &artifacts) else {
        return Err("expected missing artifact to fail".into());
    };
    assert!(
        error.to_string().contains(&missing.display().to_string()),
        "error should report affected path: {error}"
    );

    fs::create_dir_all(&missing)?;
    let Err(error) = install_binaries(&bin_dir, &artifacts) else {
        return Err("accepted a directory as an executable".into());
    };
    assert!(error.to_string().contains("not a regular file"));
    assert_eq!(fs::read_dir(&bin_dir)?.count(), 0);

    Ok(())
}

#[test]
fn missing_backup_source_rolls_back_prior_replacement() -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let bin = root.path();
    let first = bin.join("first");
    let second = bin.join("second");
    let marker = bin.join(MARKER_NAME);
    let next_marker = bin.join("marker.stage");
    fs::write(&marker, b"first\nsecond\n")?;
    fs::write(&next_marker, b"second\nfirst\n")?;
    fs::write(&first, b"original")?;
    let staged = [
        (
            String::from("first"),
            first.clone(),
            bin.join("first.stage"),
        ),
        (
            String::from("second"),
            second.clone(),
            bin.join("second.stage"),
        ),
    ];
    for (_, _, path) in &staged {
        fs::write(path, b"upgrade")?;
    }
    // The second executable disappeared between validation and its backup rename
    let existed = BTreeMap::from([
        (String::from("first"), true),
        (String::from("second"), true),
    ]);
    let Err(error) = super::publish_staged(bin, &staged, &existed, &next_marker) else {
        return Err("published a partial upgrade".into());
    };
    assert!(error.to_string().contains(&second.display().to_string()));
    assert_eq!(fs::read(first)?, b"original");
    assert!(!second.try_exists()?);
    assert_eq!(fs::read(marker)?, b"first\nsecond\n");
    assert_eq!(fs::read(next_marker)?, b"second\nfirst\n");
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn staging_read_failure_identifies_both_paths() -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    // Linux permits opening a directory as a file but fails on the first read
    let source = root.path().join("source");
    fs::create_dir(&source)?;
    let destination = root.path().join("staged");
    let Err(error) = super::stage_file(&source, &destination) else {
        return Err("copied a directory as an executable".into());
    };
    let message = error.to_string();
    assert!(message.contains(&source.display().to_string()));
    assert!(message.contains(&destination.display().to_string()));
    Ok(())
}

#[test]
fn failed_marker_publish_restores_old_and_removes_new() -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let bin = root.path();
    fs::write(bin.join("old"), b"original")?;
    let mut staged = Vec::new();
    for name in ["old", "new"] {
        let source = bin.join(format!("{name}.stage"));
        fs::write(&source, b"upgrade")?;
        staged.push((name.to_owned(), bin.join(name), source));
    }
    // Both renames succeed before the missing marker forces rollback
    let existed = BTreeMap::from([(String::from("old"), true), (String::from("new"), false)]);
    let Err(error) = super::publish_staged(bin, &staged, &existed, &bin.join("missing")) else {
        return Err("expected marker publication to fail".into());
    };
    assert!(error.to_string().contains(MARKER_NAME));
    assert_eq!(fs::read(bin.join("old"))?, b"original");
    assert_eq!(fs::read_dir(bin)?.count(), 1);
    Ok(())
}

#[test]
fn invalid_marker_preserves_the_installation() -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let bin = root.path().join("bin");
    let source = root.path().join("source");
    fs::write(&source, b"original")?;
    let artifacts = BTreeMap::from([(String::from("l2solver"), source)]);
    install_binaries(&bin, &artifacts)?;
    let marker = bin.join(MARKER_NAME);
    let valid = fs::read_to_string(&marker)?;
    fs::write(bin.join("other"), b"original")?;
    for invalid in [
        String::new(),
        String::from("../l2solver\n"),
        valid.replace("l2solver", "other"),
        valid.repeat(2),
    ] {
        fs::write(&marker, &invalid)?;
        assert!(uninstall_binaries(&bin, &["l2solver", "l2-capture-helper"]).is_err());
        assert_eq!(fs::read(bin.join("l2solver"))?, b"original");
        assert_eq!(fs::read(bin.join("other"))?, b"original");
        assert_eq!(fs::read_to_string(&marker)?, invalid);
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn refuses_symlink_marker() -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let bin = root.path();
    std::os::unix::fs::symlink("missing", bin.join(MARKER_NAME))?;
    assert!(uninstall_binaries(bin, &["l2solver"]).is_err());
    Ok(())
}

#[cfg(unix)]
#[test]
fn path_matches_directory_aliases() -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let alias = root.path().join("alias");
    std::os::unix::fs::symlink(root.path(), &alias)?;
    assert!(super::is_on_path(root.path(), Some(alias.as_os_str())));
    assert!(!super::is_on_path(
        root.path(),
        Some(root.path().join("missing").as_os_str())
    ));
    assert!(!super::is_on_path(root.path(), None));
    Ok(())
}

#[test]
fn uninstall_reports_inaccessible_marker() -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let bin = root.path().join("bin");
    fs::write(&bin, b"file in place of directory")?;
    let Err(error) = uninstall_binaries(&bin, &["l2solver"]) else {
        return Err("unexpected success for an invalid bin directory".into());
    };
    assert!(error.to_string().contains(MARKER_NAME));
    Ok(())
}

#[test]
fn oversized_marker_is_rejected_before_decoding() -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let marker = root.path().join(MARKER_NAME);
    // A marker can contain at most one line per executable
    fs::write(&marker, vec![0xff; "l2solver\n".len() + 1])?;
    let Err(error) = uninstall_binaries(root.path(), &["l2solver"]) else {
        return Err("oversized marker accepted".into());
    };
    assert!(error.to_string().contains("too large"), "{error}");
    Ok(())
}

#[test]
fn uninstall_rolls_back_and_retries_after_backup_collision() -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let bin = root.path();
    let names = ["l2-capture-helper", "l2solver"];
    let marker = bin.join(MARKER_NAME);
    let manifest = b"l2-capture-helper\nl2solver\n";
    fs::write(&marker, manifest)?;
    fs::write(bin.join(names[0]), b"helper")?;
    fs::write(bin.join(names[1]), b"cli")?;

    // Exhaust only the second target's backup slots so the first rename succeeds
    let pid = std::process::id();
    let slot = |attempt| bin.join(format!(".l2solver.l2solver-rm-{pid}-1-{attempt}.tmp"));
    let slots = 1_024;
    for attempt in 0..slots {
        fs::write(slot(attempt), b"prior operation")?;
    }
    let Err(error) = uninstall_binaries(bin, &names) else {
        return Err("expected backup exhaustion".into());
    };
    assert!(error.to_string().contains("temporary path"), "{error}");
    assert_eq!(fs::read(&marker)?, manifest);
    assert_eq!(fs::read(bin.join(names[0]))?, b"helper");
    assert_eq!(fs::read(bin.join(names[1]))?, b"cli");
    assert_eq!(fs::read_dir(bin)?.count(), slots + names.len() + 1);

    fs::remove_file(slot(1))?;
    assert_eq!(
        uninstall_binaries(bin, &names)?,
        names.map(|name| bin.join(name))
    );
    assert_eq!(fs::read(slot(0))?, b"prior operation");
    assert!(!marker.try_exists()?);
    assert_eq!(fs::read_dir(bin)?.count(), slots - 1);
    Ok(())
}

#[test]
fn partial_install_preserves_unlisted_binary() -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let bin = root.path().join("bin");
    fs::create_dir(&bin)?;
    let marker = bin.join(MARKER_NAME);
    let cli = bin.join("l2solver");
    let helper = bin.join("l2-capture-helper");
    fs::write(&marker, b"l2solver\n")?;
    fs::write(&cli, b"installed")?;
    fs::write(&helper, b"user copy")?;
    let source = root.path().join("upgrade");
    fs::write(&source, b"upgrade")?;
    let artifacts = BTreeMap::from([
        (String::from("l2solver"), source.clone()),
        (String::from("l2-capture-helper"), source),
    ]);
    let Err(error) = install_binaries(&bin, &artifacts) else {
        return Err("upgrade claimed an unlisted binary".into());
    };
    assert!(error.to_string().contains("unmanaged"), "{error}");
    assert_eq!(fs::read(&cli)?, b"installed");
    assert_eq!(fs::read(&marker)?, b"l2solver\n");
    assert_eq!(fs::read(&helper)?, b"user copy");

    let removed = uninstall_binaries(&bin, &["l2solver", "l2-capture-helper"])?;
    assert_eq!(removed, [cli]);
    assert_eq!(fs::read(&helper)?, b"user copy");
    assert_eq!(fs::read_dir(&bin)?.count(), 1);
    Ok(())
}

#[test]
fn truncated_stream_after_last_artifact_fails() -> Result<(), Box<dyn Error>> {
    let stream =
        br#"{"reason":"compiler-artifact","target":{"name":"l2solver"},"executable":"fixture"}
{"reason":"build-finished""#;
    let Err(error) = collect_artifacts(&stream[..], &["l2solver"]) else {
        return Err("accepted truncated Cargo stream".into());
    };
    assert!(
        error
            .downcast_ref::<serde_json::Error>()
            .is_some_and(serde_json::Error::is_eof)
    );
    Ok(())
}

#[test]
fn windows_executable_suffix_is_preserved_across_install_and_uninstall()
-> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let source = root.path().join("l2solver.exe");
    let bin_dir = root.path().join("prefix/bin");
    fs::write(&source, b"pe-binary")?;

    let stream = serde_json::json!({
        "reason": "compiler-artifact",
        "target": {"name": "l2solver"},
        "executable": source,
    })
    .to_string();
    let artifacts = collect_artifacts_with_suffix(Cursor::new(stream), &["l2solver"], ".exe")?;
    assert_eq!(artifacts.get("l2solver.exe"), Some(&source));

    let installed = install_binaries(&bin_dir, &artifacts)?;
    assert_eq!(installed, vec![bin_dir.join("l2solver.exe")]);
    assert_eq!(fs::read(bin_dir.join("l2solver.exe"))?, b"pe-binary");
    assert!(!bin_dir.join("l2solver").exists());
    assert_eq!(
        fs::read_to_string(bin_dir.join(MARKER_NAME))?,
        "l2solver.exe\n"
    );

    let filenames = installed_filenames(&["l2solver"], ".exe");
    let known = filenames.iter().map(String::as_str).collect::<Vec<_>>();
    let removed = uninstall_binaries(&bin_dir, &known)?;
    assert_eq!(removed, vec![bin_dir.join("l2solver.exe")]);
    assert!(!bin_dir.join("l2solver.exe").exists());
    assert!(!bin_dir.join(MARKER_NAME).exists());
    Ok(())
}
