use super::{Fixture, TestResult, json_field, json_field_mut, read_manifest, write_manifest};
use l2_workbench::job::{Counter, Job, MemoryBudget, cache::SourceIdentity};
use serde_json::Value;
use std::{fs, path::Path};

fn write_result(fixture: &Fixture, staging: &Path, artifact_digest: bool) -> TestResult {
    fixture.write_gzip_output(staging, "artifact.bin", b"artifact-content", b"summary")?;
    fs::write(staging.join("limitations.txt"), b"limitations")?;
    if artifact_digest {
        let SourceIdentity::Sha256(digest) =
            SourceIdentity::sha256_file(staging.join("artifact.bin"))?
        else {
            return Err("artifact digest is unavailable".into());
        };
        let mut manifest = read_manifest(staging)?;
        *json_field_mut(&mut manifest, "/artifacts/0")?
            .as_object_mut()
            .ok_or("artifact record is not an object")?
            .entry("sha256")
            .or_insert(Value::Null) = Value::String(digest);
        write_manifest(staging, &manifest)?;
    }
    Ok(())
}

fn publish_result(fixture: &Fixture, job: &Job, artifact_digest: bool) -> TestResult {
    fixture
        .inspect()?
        .publish(&fixture.identity, job, |staging| {
            write_result(fixture, staging, artifact_digest)
        })
        .map(|((), _)| ())
}

fn set_summary_digest(fixture: &Fixture, replacement: Value) -> TestResult {
    fixture.mutate_manifest(|manifest| {
        let summary = json_field_mut(manifest, "/l2solver_result/output_files")?
            .as_array_mut()
            .and_then(|outputs| {
                outputs
                    .iter_mut()
                    .find(|o| o.get("file").and_then(Value::as_str) == Some("summary.txt"))
            })
            .ok_or("summary stamp is missing")?;
        *summary
            .get_mut("sha256")
            .ok_or("summary digest is missing")? = replacement;
        Ok(())
    })
}

fn sum_file_sizes(dir: &Path, names: &[&str]) -> TestResult<u64> {
    let mut total = 0_u64;
    for name in names {
        total += fs::metadata(dir.join(name))?.len();
    }
    Ok(total)
}

#[test]
fn strict_reuse_accepts_unchanged_outputs_with_matching_digests() -> TestResult {
    let fixture = Fixture::new()?;
    publish_result(&fixture, &Job::new("publish"), true)?;
    let manifest = read_manifest(&fixture.output)?;
    let outputs = json_field(&manifest, "/l2solver_result/output_files")?
        .as_array()
        .ok_or("output stamps are missing")?;
    assert_eq!(outputs.len(), 4);
    for output in outputs {
        let name = output
            .get("file")
            .and_then(Value::as_str)
            .ok_or("output file name is missing")?;
        let SourceIdentity::Sha256(actual) =
            SourceIdentity::sha256_file(fixture.output.join(name))?
        else {
            return Err("output digest is unavailable".into());
        };
        assert_eq!(
            output.get("sha256").and_then(Value::as_str),
            Some(actual.as_str())
        );
    }
    assert!(fixture.reuse(true)?.is_some_and(|r| r.complete));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn reuse_rejects_shared_writable_manifest_output_or_subdirectory() -> TestResult {
    use std::{io, os::unix::fs::PermissionsExt};

    for strict in [false, true] {
        let fixture = Fixture::new()?;
        publish_result(&fixture, &Job::new("publish"), true)?;
        let existing = fixture.inspect()?;
        fs::set_permissions(
            fixture.output.join("manifest.json"),
            fs::Permissions::from_mode(0o664),
        )?;
        let error = existing
            .reuse(
                &fixture.identity,
                Some(&fixture.input),
                strict,
                &Job::new("reuse"),
            )
            .err()
            .ok_or("reuse accepted an unsafe manifest")?;
        assert_eq!(
            error.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::PermissionDenied),
            "strict={strict}: {error}"
        );
    }

    // Matching bytes are insufficient when another user can write the file
    let fixture = Fixture::new()?;
    publish_result(&fixture, &Job::new("publish"), true)?;
    fs::set_permissions(
        fixture.output.join("artifact.bin"),
        fs::Permissions::from_mode(0o664),
    )?;
    let error = fixture
        .reuse(true)
        .err()
        .ok_or("strict reuse accepted a shared-writable file")?;
    assert_eq!(
        error.downcast_ref::<io::Error>().map(io::Error::kind),
        Some(io::ErrorKind::PermissionDenied),
        "{error}"
    );

    let sub = Fixture::new()?;
    publish_result(&sub, &Job::new("publish"), true)?;
    let artifact = sub.output.join("artifact.bin");
    fs::remove_file(&artifact)?;
    fs::create_dir(&artifact)?;
    fs::set_permissions(&artifact, fs::Permissions::from_mode(0o777))?;
    assert!(sub.inspect().is_err());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn strict_reuse_accepts_publication_with_group_umask() -> TestResult {
    use std::{os::unix::fs::PermissionsExt, process::Command};

    const CHILD: &str = "L2_TEST_RESULT_UMASK_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let fixture = Fixture::new()?;
        fs::set_permissions(fixture.root.path(), fs::Permissions::from_mode(0o700))?;
        for operation in ["publish", "refresh"] {
            publish_result(&fixture, &Job::new(operation), true)?;
            assert!(fixture.reuse(true)?.is_some_and(|r| r.complete));
        }
        return Ok(());
    }

    // Set the process umask in a child so concurrent tests keep their normal permissions
    let output = Command::new("sh")
        .args(["-c", "umask 002; exec \"$@\"", "group-umask"])
        .arg(std::env::current_exe()?)
        .args([
            "--exact",
            "result_directory::tests::strict_reuse::strict_reuse_accepts_publication_with_group_umask",
        ])
        .env(CHILD, "1")
        .output()?;
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[test]
fn strict_reuse_rejects_same_length_changes_to_each_non_artifact_output() -> TestResult {
    for name in ["summary.txt", "evidence.jsonl.gz", "limitations.txt"] {
        let fixture = Fixture::new()?;
        publish_result(&fixture, &Job::new("publish"), false)?;
        let path = fixture.output.join(name);
        let mut bytes = fs::read(&path)?;
        *bytes.first_mut().ok_or("test output must not be empty")? ^= 1;
        fs::write(path, bytes)?;
        let existing = fixture.inspect()?;
        for strict in [true, false] {
            assert!(
                existing
                    .reuse(
                        &fixture.identity,
                        Some(&fixture.input),
                        strict,
                        &Job::new("reuse")
                    )
                    .is_err(),
                "reuse (strict={strict}) missed a change to {name}"
            );
        }
    }
    Ok(())
}

#[test]
fn default_and_strict_reuse_validate_output_digests() -> TestResult {
    // Keep the file intact so only the digest contradicts the result receipt
    let wrong = Fixture::new()?;
    publish_result(&wrong, &Job::new("publish"), false)?;
    set_summary_digest(&wrong, Value::String("0".repeat(64)))?;
    let Err(error) = wrong.reuse(false) else {
        return Err("default reuse accepted an incorrect output digest".into());
    };
    assert!(error.to_string().contains("summary.txt"), "{error}");

    let missing = Fixture::new()?;
    publish_result(&missing, &Job::new("publish"), false)?;
    set_summary_digest(&missing, Value::Null)?;
    let existing = missing.inspect()?;
    for strict in [false, true] {
        let Err(error) = existing.reuse(
            &missing.identity,
            Some(&missing.input),
            strict,
            &Job::new("reuse"),
        ) else {
            return Err("reuse accepted an unhashed output".into());
        };
        assert!(error.to_string().contains("--refresh"), "{error}");
    }
    Ok(())
}

fn assert_reuse_digest_budgets(
    existing: &crate::result_directory::ResultDirectory,
    fixture: &Fixture,
    expected: u64,
    strict: bool,
) -> TestResult {
    let memory = MemoryBudget::new(1024 * 1024);
    let ok_job = Job::with_memory_budget("reuse", &memory);
    assert!(
        existing
            .reuse(&fixture.identity, Some(&fixture.input), strict, &ok_job)?
            .is_some()
    );
    assert_eq!(
        ok_job.snapshot()?.counters.get(&Counter::Bytes),
        Some(&expected)
    );

    let zero_mem = MemoryBudget::new(0);
    let Err(error) = existing.reuse(
        &fixture.identity,
        Some(&fixture.input),
        strict,
        &Job::with_memory_budget("reuse without scratch", &zero_mem),
    ) else {
        return Err("reuse ignored its digest buffer budget".into());
    };
    assert!(
        crate::memory_error::find(error.as_ref()).is_some(),
        "{error}"
    );
    Ok(())
}

#[test]
fn publication_and_reuse_account_for_digest_reads_and_memory_budgets() -> TestResult {
    let fixture = Fixture::new()?;
    let job = Job::new("publish");
    publish_result(&fixture, &job, true)?;
    let pub_expected = sum_file_sizes(
        &fixture.output,
        &["summary.txt", "evidence.jsonl.gz", "limitations.txt"],
    )?;
    assert_eq!(
        job.snapshot()?.counters.get(&Counter::Bytes),
        Some(&pub_expected)
    );

    let denied_pub = Fixture::new()?;
    let denied_mem = MemoryBudget::new(0);
    let Err(error) = publish_result(
        &denied_pub,
        &Job::with_memory_budget("publish", &denied_mem),
        false,
    ) else {
        return Err("publication ignored its digest buffer budget".into());
    };
    assert!(
        crate::memory_error::find(error.as_ref()).is_some(),
        "{error}"
    );
    assert!(!denied_pub.output.exists());

    let reuse_fixture = Fixture::new()?;
    publish_result(&reuse_fixture, &Job::new("publish"), false)?;
    let existing = reuse_fixture.inspect()?;
    let expected = sum_file_sizes(
        &reuse_fixture.output,
        &[
            "artifact.bin",
            "summary.txt",
            "evidence.jsonl.gz",
            "limitations.txt",
        ],
    )?;
    for strict in [false, true] {
        assert_reuse_digest_budgets(&existing, &reuse_fixture, expected, strict)?;
    }

    let cancelled = Job::new("cancelled reuse");
    cancelled.request_cancel();
    assert!(
        existing
            .reuse(
                &reuse_fixture.identity,
                Some(&reuse_fixture.input),
                true,
                &cancelled
            )
            .is_err()
    );
    Ok(())
}

#[test]
fn named_output_recheck_rejects_replacement_of_the_held_file() -> TestResult {
    let fixture = Fixture::new()?;
    publish_result(&fixture, &Job::new("publish"), false)?;
    let existing = fixture.inspect()?;
    let super::super::manifest::DirectoryState::Owned { prepared, .. } = &existing.state else {
        return Err("published result should be owned".into());
    };
    let held = prepared.open_file("summary.txt")?;
    super::super::stamp::verify_named_file(prepared, "summary.txt", &held.metadata()?)?;

    // Keep the original inode linked while the output name points to a different file
    let parent = fixture.output.parent().ok_or("fixture parent is missing")?;
    fs::rename(
        fixture.output.join("summary.txt"),
        parent.join("original-summary"),
    )?;
    fs::write(fixture.output.join("summary.txt"), b"SUMMARY")?;
    assert!(
        super::super::stamp::verify_named_file(prepared, "summary.txt", &held.metadata()?).is_err()
    );
    Ok(())
}
