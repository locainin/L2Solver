//! Child identity comes from mapped fields and original verified members

use super::{TestResult, capture, fs, invoke, stored_zip};
use l2_workbench::sha256;
use serde_json::{Value, json};

#[test]
fn mapped_child_replays_and_rejects_changed_bytes() -> TestResult {
    let root = tempfile::tempdir()?;
    let result = root.path().join("result");
    let zip = stored_zip(&[("payload", b"nested observation")])?;
    let child = capture(&zip, false)?;
    let hash = sha256(&child);
    let (first, last) = child.split_at(child.len() / 2);
    let manifest = |offset: usize, bytes: &[u8]| {
        json!({"whole":hash,"chunk":sha256(bytes),"start":offset,"size":child.len()}).to_string()
    };
    let outer = stored_zip(&[
        ("end.json", manifest(first.len(), last).as_bytes()),
        ("b", last),
        ("start.json", manifest(0, first).as_bytes()),
        ("a", first),
    ])?;
    fs::write(root.path().join("input"), capture(&outer, false)?)?;
    let recover = |verify: bool, expected| {
        let mut args = vec![
            "workbench",
            "recover-collections",
            "input",
            "-o",
            "result",
            "--fragment-map",
            "whole,chunk,start,size",
        ];
        if verify {
            args.push("--verify");
        }
        invoke(root.path(), &args, expected)
    };
    recover(false, 0)?;
    assert_eq!(
        fs::read(result.join(&hash).join(format!("{}.zip", sha256(&zip))))?,
        zip
    );
    let replay = recover(true, 0)?;
    assert_eq!(
        serde_json::from_slice::<Value>(&replay.stdout)?.get("verified"),
        Some(&Value::Bool(true))
    );
    let search = invoke(
        root.path(),
        &[
            "workbench",
            "search-collections",
            "result",
            "nested observation",
        ],
        0,
    )?;
    assert!(String::from_utf8(search.stdout)?.contains(&sha256(&zip)));
    fs::write(result.join(format!("{hash}.pcap")), b"changed")?;
    recover(true, 1)?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn recursive_workspace_resumes_from_verified_parent() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let child = capture(&stored_zip(&[("payload", b"child")])?, false)?;
    let hash = sha256(&child);
    let manifest = json!({"hash":hash,"piece":hash,"offset":0,"length":child.len()}).to_string();
    let outer = stored_zip(&[("file.json", manifest.as_bytes()), ("part", &child)])?;
    fs::write(root.join("input"), capture(&outer, false)?)?;
    let command = |flag: &str, expected| {
        invoke(
            root,
            &[
                "workbench",
                "recover-collections",
                "input",
                "-o",
                "publication",
                "--fragment-map",
                "hash,piece,offset,length",
                flag,
                "job",
            ],
            expected,
        )
    };
    let out = command("--workspace", 0)?;
    let index = root.join("publication/investigation.json");
    let expected = fs::read(&index)?;
    // Retain the durable parent step and the child's journal, simulating a stop
    // before the child's package was installed
    fs::remove_dir_all(root.join("publication"))?;
    fs::remove_file(root.join("job/results/investigation.json"))?;
    fs::remove_file(root.join("job/steps/0001.json"))?;
    fs::remove_dir_all(root.join("job/results").join(&hash))?;
    let resumed = command("--resume", 0)?;
    assert_eq!(fs::read(&index)?, expected);
    assert_eq!(resumed.stdout, out.stdout);
    command("--resume", 0)?;
    fs::write(root.join("job/steps/0000.json"), b"{}")?;
    command("--resume", 1)?;
    assert_eq!(fs::read(index)?, expected);
    Ok(())
}

#[test]
fn automatic_nested_and_mapped_captures() -> TestResult {
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;

    let root = tempfile::tempdir()?;
    let child = capture(&stored_zip(&[("result", b"recovered")])?, false)?;
    let digest = sha256(&child);
    let (a, b) = child.split_at(child.len() / 2);
    let describe = |offset: usize, part: &[u8]| {
        json!({
        "capture_sha256":digest,"fragment_sha256":sha256(part),"byte_offset":offset,"total_bytes":child.len()
    }).to_string()
    };
    let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
    gzip.write_all(&stored_zip(&[("unknown", &child)])?)?;
    let outer = stored_zip(&[
        ("raw", &child),
        ("wrapped", &gzip.finish()?),
        ("chunk-a", a),
        ("chunk-b", b),
        ("a.json", describe(0, a).as_bytes()),
        ("b.json", describe(a.len(), b).as_bytes()),
        ("invalid", b"\x1f\x8b\x08broken"),
    ])?;
    fs::write(root.path().join("input"), capture(&outer, false)?)?;
    invoke(
        root.path(),
        &[
            "workbench",
            "recover-collections",
            "input",
            "--recursive",
            "-o",
            "tree",
        ],
        3,
    )?;
    let index: Value =
        serde_json::from_slice(&fs::read(root.path().join("tree/investigation.json"))?)?;
    assert_eq!(index.get("capture_count"), Some(&json!(2)));
    assert_eq!(index.get("blocked_branches"), Some(&json!(1)));
    let branches = index
        .get("branches")
        .and_then(Value::as_array)
        .ok_or("branches")?;
    assert_eq!(
        branches
            .iter()
            .filter(|b| b.get("sha256") == Some(&json!(digest)))
            .count(),
        3
    );
    assert!(
        branches
            .iter()
            .any(|b| b.pointer("/parts/0/via/1/operation") == Some(&json!("zip_member")))
    );
    assert_eq!(
        fs::read(root.path().join(format!("tree/{digest}.pcap")))?,
        child
    );
    Ok(())
}

#[test]
fn unified_investigation_lifecycle() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let leaf = stored_zip(&[("note.txt", b"independent content")])?;
    let capture_bytes = capture(&leaf, false)?;
    let carrier = stored_zip(&[("opaque.data", &capture_bytes)])?;
    fs::write(dir.join("input.pcap"), capture(&carrier, false)?)?;
    let run = |args: &[&str]| -> TestResult<String> {
        Ok(String::from_utf8(invoke(dir, args, 0)?.stdout)?)
    };
    let hash = sha256(b"independent content");
    run(&[
        "investigate",
        "input.pcap",
        "-o",
        "case/",
        "--max-depth",
        "3",
    ])?;
    assert!(run(&["workspace", "list"])?.contains("case.job"));
    assert!(run(&["status", "case"])?.contains("capture_count"));
    run(&["resume", "case.job"])?;
    run(&["verify", "case", "--source", "input.pcap"])?;
    assert!(run(&["artifacts", "case"])?.contains(&hash));
    assert!(run(&["provenance", "case", "--artifact", &hash])?.contains(&sha256(&carrier)));
    run(&["index", "case", "-o", "catalog.sqlite"])?;
    assert!(run(&["search", "catalog.sqlite", "independent content"])?.contains(&hash));
    assert!(run(&["search", "case", "independent content"])?.contains(&hash));
    run(&["export", "case", "--artifact", &hash, "-o", "file"])?;
    assert_eq!(fs::read(dir.join("file"))?, b"independent content");
    run(&["workspace", "clean", "case.job", "--dry-run"])?;
    let status: serde_json::Value =
        serde_json::from_str(&run(&["storage", "status", "case.job"])?)?;
    assert_eq!(
        status.pointer("/report/completed_steps"),
        Some(&serde_json::json!(2))
    );
    assert_eq!(
        status.pointer("/report/collections/root/cursor/phase"),
        Some(&serde_json::json!("Ready"))
    );
    assert_eq!(
        status.pointer("/report/limits/max_depth"),
        Some(&serde_json::json!(3))
    );
    assert!(run(&["status", "case.job/jobs/root"])?.contains("committed_page"));
    let wrong = invoke(
        dir,
        &[
            "workbench",
            "recover-collections",
            "input.pcap",
            "-o",
            "different",
            "--resume",
            "case.job",
            "--clean-scratch",
        ],
        1,
    )?;
    assert!(String::from_utf8(wrong.stderr)?.contains("does not match"));
    Ok(())
}

#[test]
fn depth_hint_extends_the_frozen_plan_without_overwriting_it() -> TestResult {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let leaf = capture(&stored_zip(&[("proof", b"child bytes")])?, false)?;
    let parent = capture(&stored_zip(&[("capture", &leaf)])?, false)?;
    fs::write(root.join("in.pcap"), parent)?;
    let run = |args: &[&str], expected| invoke(root, args, expected);
    let initial = run(
        &[
            "investigate",
            "in.pcap",
            "-o",
            "first run",
            "--max-depth",
            "0",
            "--max-members",
            "321",
        ],
        3,
    )?;
    let advice = String::from_utf8(initial.stderr)?;
    assert!(
        advice.contains("l2solver extend 'first run.job'") && advice.contains("--max-depth"),
        "{advice}"
    );
    let original = fs::read(root.join("first run/investigation.json"))?;
    let extend = [
        "extend",
        "first run.job",
        "-o",
        "second",
        "--max-depth",
        "2",
    ];
    let output = run(&extend, 0)?;
    let report: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report.get("capture_count"), Some(&json!(2)));
    assert_eq!(report.pointer("/limits/max_members"), Some(&json!(321)));
    assert_eq!(
        fs::read(root.join("first run/investigation.json"))?,
        original
    );
    run(&["verify", "second", "--source", "in.pcap"], 0)?;
    run(&["resume", "second.job"], 0)?;
    run(
        &["extend", "second.job", "-o", "smaller", "--max-depth", "1"],
        1,
    )?;
    assert!(!root.join("smaller.job").exists());
    Ok(())
}
