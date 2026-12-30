//! Assisted workbench checks are separate from discovery on the original captures

use super::{FIXTURES, TestResult, digest, root};
use l2_workbench::evidence::Case;
use serde_json::Value;
use std::{fs, path::Path, process::Command};

fn case(command: &mut Command, code: i32) -> TestResult<Case> {
    let output = command.output()?;
    assert_eq!(
        output.status.code(),
        Some(code),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(Case::from_json(&output.stdout)?)
}

fn workbench(op: &str, source: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_l2solver"));
    command.args(["workbench", op]).arg(source);
    command
}

#[test]
#[ignore = "requires original workbench cases"]
fn single_join_matches_ordered_input_bytes() -> TestResult {
    for (fixture, (first, total)) in FIXTURES.iter().skip(1).zip([(90, 57), (91, 59), (244, 65)]) {
        let path = root()?.join(format!("{}-recovery/solved.json", fixture.name));
        for count in [15, 16, total] {
            let mut cmd = workbench("concatenate", &path);
            for node in first..first + count {
                cmd.arg("--node").arg(node.to_string());
            }
            let result = case(&mut cmd, 0)?;
            let mut expected = Vec::new();
            for id in first..first + count {
                let blob = result
                    .node(id)
                    .and_then(|n| n.blob.as_deref())
                    .and_then(|id| result.blob(id))
                    .ok_or("join input missing")?;
                expected.extend_from_slice(&blob.bytes);
            }
            let joined = result
                .nodes()
                .iter()
                .rev()
                .find(|n| n.kind == "concatenated_object")
                .and_then(|n| n.blob.as_deref())
                .and_then(|id| result.blob(id))
                .ok_or("join missing")?;
            assert!(
                expected.as_slice() == joined.bytes.as_slice(),
                "join order changed"
            );
            if count == total {
                assert_eq!(digest(&expected), fixture.archive);
            }
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires original gzip control cases"]
fn gzip_sequences_validate_all_members() -> TestResult {
    let path = root()?.join("crosscurrent-recovery/gzip");
    let control = digest(b"north\nsouth\n");
    for (file, node, hash) in [
        ("single", 14, Some(control.as_str())),
        ("multi", 14, Some(control.as_str())),
        ("junk", 14, None),
        (
            "ftp-case",
            441,
            Some("8aeb060e2330ab2c40455d56707e42952d4e0c91876f9d8866669606fb443ea0"),
        ),
    ] {
        let mut cmd = workbench("decode", &path.join(format!("{file}.json")));
        cmd.arg("--node")
            .arg(node.to_string())
            .arg("--recipe")
            .arg(path.join("recipe.json"));
        let decoded = case(&mut cmd, if hash.is_some() { 0 } else { 3 })?;
        let output = decoded
            .nodes()
            .iter()
            .rev()
            .find(|n| n.kind == "decoding_output")
            .ok_or("missing decode status")?;
        for field in ["constraints_satisfied", "operation_completed"] {
            assert_eq!(
                output.details.get(field).and_then(Value::as_bool),
                Some(hash.is_some())
            );
        }
        if let Some(expected) = hash {
            let blob = output
                .blob
                .as_deref()
                .and_then(|id| decoded.blob(id))
                .ok_or("missing decoded bytes")?;
            assert_eq!(digest(&blob.bytes), expected);
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires original SMTP boundary captures"]
fn smtp_line_limit_keeps_transport_complete() -> TestResult {
    for (lines, hash) in [
        (
            256,
            "9b246c6d882f6dae9796c94d42b9657bc1d6b8d29f33ba8187bbe8ee6bd1f248",
        ),
        (
            257,
            "6792751d513f8a27b9aa887c9b606ec27d4f8cf8218c4e352c558d669a0a4b99",
        ),
    ] {
        let path = root()?.join(format!("crosscurrent-recovery/smtp/lines-{lines}.pcap"));
        let built = case(&mut workbench("build", &path), 0)?;
        let id = format!("sha256:{hash}");
        assert!(
            built
                .nodes()
                .iter()
                .any(|n| n.kind == "tcp_byte_run" && n.blob.as_deref() == Some(&id))
        );
        let blob = built.blob(&id).ok_or("missing SMTP payload")?;
        assert_eq!(blob.bytes.len(), 3633);
        assert_eq!(digest(&blob.bytes), hash);
        let alternative = built.nodes().iter().find(|n| {
            n.kind == "application_checks"
                && n.details
                    .pointer("/ftp/budget_impact")
                    .and_then(Value::as_str)
                    == Some("alternative_candidate")
        });
        assert_eq!(alternative.is_some(), lines == 257);
        if let Some(node) = alternative {
            assert_eq!(
                node.details
                    .pointer("/ftp/budget_omissions/0/range/length")
                    .and_then(Value::as_u64),
                Some(6)
            );
        }
    }
    Ok(())
}

fn refine(source: &Path, dest: &Path) -> TestResult<Value> {
    let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .arg("refine")
        .arg(source)
        .args([
            "--no-cache",
            "--profile",
            "deep",
            "--progress",
            "never",
            "-o",
        ])
        .arg(dest)
        .output()?;
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    Ok(serde_json::from_slice(&fs::read(
        dest.join("manifest.json"),
    )?)?)
}

#[test]
#[ignore = "requires the original Harbor archive and expanded case"]
fn harbor_refinement_separates_member_coverage_from_search() -> TestResult {
    let path = root()?.join("recovery");
    let temp = tempfile::tempdir()?;
    let input = Case::from_json(&fs::read(path.join("expanded-case.json"))?)?;
    let gzip = input
        .blob("sha256:bcc1e22329216995a3fa1b6d19d869fd72cf5c113f6347aa6c2223084e29a128")
        .ok_or("missing gzip")?;
    assert_eq!(gzip.bytes.len(), 1_159_821);
    let source = temp.path().join("source.gz");
    fs::write(&source, &gzip.bytes)?;
    let decoded = refine(&source, &temp.path().join("decoded"))?;
    let database = "03f8249b8c3f56d12e07f470c36afa3cd6d9403564d8ec85fdf9012d08c5d869";
    assert!(
        decoded
            .get("artifacts")
            .and_then(Value::as_array)
            .ok_or("artifacts missing")?
            .iter()
            .any(|a| a.get("sha256").and_then(Value::as_str) == Some(database))
    );
    let expanded = refine(&path.join("harbor.zip"), &temp.path().join("expanded"))?;
    for field in ["verified_entries_retained", "declared_entries"] {
        assert_eq!(
            expanded
                .pointer(&format!("/sources/0/zip_coverage/{field}"))
                .and_then(Value::as_u64),
            Some(4)
        );
    }
    assert!(
        expanded
            .pointer("/sources/0/region_search_omissions/incomplete_reports")
            .and_then(Value::as_u64)
            .is_some_and(|v| v > 0)
    );
    Ok(())
}
