use serde_json::Value;
use std::{error::Error, fs, path::Path, process::Command};

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

fn cli(root: &Path, args: &[&str], success: bool) -> Result {
    let result = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .current_dir(root)
        .arg("evidence")
        .args(args)
        .output()?;
    assert_eq!(result.status.success(), success, "{args:?} {result:?}");
    Ok(())
}

#[test]
fn portable_bundle_detects_changes() -> Result {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    for file in ["secret.json", "capture", "policy", "aggregate"] {
        fs::write(root.join(file), r#"{"schema_version":8,"private":"alice"}"#)?;
    }
    let inputs = [
        "--report",
        "secret.json",
        "--capture",
        "capture",
        "--policy",
        "policy",
        "--aggregate",
        "aggregate",
        "--link",
        "report:1=capture:1",
        "--link",
        "aggregate:1=report:1",
    ];
    for name in ["first", "second"] {
        cli(root, &[&["create", name][..], &inputs].concat(), true)?;
    }
    let manifest = fs::read(root.join("first/manifest.json"))?;
    assert_eq!(manifest, fs::read(root.join("second/manifest.json"))?);
    let doc: Value = serde_json::from_slice(&manifest)?;
    assert_eq!(doc.get("schema_version").and_then(Value::as_u64), Some(1));
    assert_eq!(
        doc.get("relationships")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(2)
    );
    assert!(doc.pointer("/tool/features").is_some_and(Value::is_array));
    let artifacts = doc
        .get("artifacts")
        .and_then(Value::as_array)
        .ok_or("missing artifacts")?;
    assert_eq!(artifacts.len(), 4);
    let size = fs::metadata(root.join("secret.json"))?.len();
    for (artifact, role) in
        artifacts
            .iter()
            .zip(["report:1", "capture:1", "policy:1", "aggregate:1"])
    {
        assert_eq!(artifact.get("id").and_then(Value::as_str), Some(role));
        assert_eq!(artifact.get("bytes").and_then(Value::as_u64), Some(size));
        assert_eq!(
            artifact.get("schema_version").and_then(Value::as_u64),
            (role != "capture:1").then_some(8)
        );
    }
    fs::remove_file(root.join("secret.json"))?;
    cli(root, &["verify", "first"], true)?;
    cli(root, &["create", "first", "--capture", "capture"], false)?;
    assert_eq!(manifest, fs::read(root.join("first/manifest.json"))?);
    fs::write(
        root.join("first/report-1"),
        r#"{"schema_version":8,"private":"carol"}"#,
    )?;
    cli(root, &["verify", "first"], false)?;
    fs::remove_file(root.join("second/policy-1"))?;
    cli(root, &["verify", "second"], false)?;
    Ok(())
}

#[test]
fn metadata_needs_originals() -> Result {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    fs::write(root.join("private"), "abc")?;
    cli(
        root,
        &["create", "out", "--metadata-only", "--capture", "private"],
        true,
    )?;
    assert_eq!(fs::read_dir(root.join("out"))?.count(), 1);
    let manifest = fs::read_to_string(root.join("out/manifest.json"))?;
    assert!(!manifest.contains("private") && !manifest.contains("\"abc\""));
    assert!(manifest.contains("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    cli(root, &["verify", "out"], false)?;
    cli(root, &["verify", "out", "--capture", "private"], true)?;
    fs::write(root.join("private"), "abd")?;
    cli(root, &["verify", "out", "--capture", "private"], false)?;
    Ok(())
}

#[test]
fn invalid_exports_leave_no_bundle() -> Result {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    fs::write(root.join("small"), "abcd")?;
    for extra in [
        &["--link", "report:1=capture:1"][..],
        &["--max-bytes", "3"],
        &["--policy", "missing"],
    ] {
        cli(
            root,
            &[&["create", "out", "--capture", "small"][..], extra].concat(),
            false,
        )?;
        assert!(!root.join("out").exists());
    }
    Ok(())
}

#[test]
fn detached_signature_binds_manifest() -> Result {
    if Command::new("openssl").arg("version").output().is_err() {
        return Ok(());
    }
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    for args in [
        &["genpkey", "-algorithm", "ED25519", "-out", "key"][..],
        &["pkey", "-in", "key", "-pubout", "-out", "pub"],
    ] {
        assert!(
            Command::new("openssl")
                .current_dir(root)
                .args(args)
                .status()?
                .success()
        );
    }
    let sign = ["sign", "out", "--private-key", "key", "--signature", "sig"];
    let verify = ["verify", "out", "--public-key", "pub", "--signature", "sig"];
    fs::write(root.join("input"), "abc")?;
    cli(root, &["create", "out", "--capture", "input"], true)?;
    cli(root, &sign, true)?;
    cli(root, &sign, false)?;
    cli(root, &verify, true)?;
    cli(root, &["create", "other", "--policy", "input"], true)?;
    cli(
        root,
        &[
            "verify",
            "other",
            "--public-key",
            "pub",
            "--signature",
            "sig",
        ],
        false,
    )?;
    fs::write(root.join("sig"), [0; 64])?;
    cli(root, &verify, false)?;
    Ok(())
}

#[test]
fn reject_unexpected_files_and_manifest_edits() -> Result {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    fs::write(root.join("input"), "abc")?;
    cli(root, &["create", "out", "--capture", "input"], true)?;
    fs::write(root.join("out/extra"), "untracked")?;
    cli(root, &["verify", "out"], false)?;
    fs::remove_file(root.join("out/extra"))?;
    let path = root.join("out/manifest.json");
    let original = fs::read_to_string(&path)?;
    fs::write(
        &path,
        original.replace(env!("CARGO_PKG_VERSION"), "0.0.0-edited"),
    )?;
    cli(root, &["verify", "out"], false)?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn private_bundle_rejects_symlinks() -> Result {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    fs::write(root.join("input"), "abc")?;
    cli(
        root,
        &["create", "out", "--capture", "input", "--max-bytes", "3"],
        true,
    )?;
    assert_eq!(
        fs::metadata(root.join("out"))?.permissions().mode() & 0o077,
        0
    );
    let payload = root.join("out/capture-1");
    fs::remove_file(&payload)?;
    symlink(root.join("input"), payload)?;
    cli(root, &["verify", "out"], false)?;
    Ok(())
}

#[test]
fn never_replaces_empty_directory() -> Result {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    fs::create_dir(root.join("out"))?;
    fs::write(root.join("input"), "a")?;
    cli(root, &["create", "out", "--capture", "input"], false)?;
    assert_eq!(fs::read_dir(root.join("out"))?.count(), 0);
    Ok(())
}

#[test]
fn ordered_originals_and_cumulative_limit() -> Result {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    fs::write(root.join("a"), "abc")?;
    fs::write(root.join("b"), "def")?;
    for (limit, ok) in [("5", false), ("6", true)] {
        cli(
            root,
            &[
                "create",
                "out",
                "--metadata-only",
                "--capture",
                "a",
                "--capture",
                "b",
                "--max-bytes",
                limit,
            ],
            ok,
        )?;
    }
    cli(
        root,
        &["verify", "out", "--capture", "a", "--capture", "b"],
        true,
    )?;
    cli(
        root,
        &["verify", "out", "--capture", "b", "--capture", "a"],
        false,
    )?;
    cli(
        root,
        &["verify", "out", "--capture", "a", "--policy", "b"],
        false,
    )?;
    Ok(())
}

#[test]
fn rejects_invalid_roles_and_counts() -> Result {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    fs::write(root.join("a"), "abc")?;
    for link in [
        "capture:1=report:1",
        "report:1=policy:1",
        "report:1=report:1",
        "report:1=../a",
    ] {
        cli(
            root,
            &[
                "create",
                "out",
                "--capture",
                "a",
                "--report",
                "a",
                "--link",
                link,
            ],
            false,
        )?;
    }
    cli(root, &["create", "out"], false)?;
    let mut args = vec!["create", "out", "--metadata-only"];
    for _ in 0..257 {
        args.extend(["--capture", "a"]);
    }
    cli(root, &args, false)?;
    assert!(!root.join("out").exists());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn immutable_bundle_is_read_only() -> Result {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    fs::write(root.join("a"), "abc")?;
    let create = [
        "create",
        "out",
        "--immutable",
        "--aggregate",
        "a",
        "--policy",
        "a",
        "--link",
        "aggregate:1=policy:1",
    ];
    cli(root, &create, true)?;
    cli(root, &create, false)?;
    assert_eq!(fs::read_dir(root)?.count(), 2);
    cli(root, &["verify", "out"], true)?;
    for path in [
        "out",
        "out/manifest.json",
        "out/aggregate-1",
        "out/policy-1",
    ] {
        assert_eq!(
            fs::metadata(root.join(path))?.permissions().mode() & 0o277,
            0
        );
    }
    fs::set_permissions(root.join("out"), fs::Permissions::from_mode(0o700))?;
    Ok(())
}
