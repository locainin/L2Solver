use super::{
    Fixture, ResultIdentity, ResultKind, TestResult, assert_invalid_snapshot_error,
    assert_manifest_limit_error, insert_json_field, inspect, json_field, json_field_mut,
    publish_refine_result, read_manifest, set_json_field, write_manifest,
};
use crate::result_directory::ResultDirectory;
use l2_workbench::job::{
    Job, JobError, MemoryBudget, MemoryError,
    cache::{SourceFingerprint, SourceIdentity},
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, Read, Seek},
};

#[test]
fn complete_and_partial_results_reuse_with_expected_status() -> TestResult {
    let fixture = Fixture::new()?;
    assert!(fixture.reuse(false)?.is_none());
    fixture.publish("complete", b"artifact-content")?;
    let reused = fixture
        .reuse(false)?
        .ok_or("owned result should be available")?;
    assert!(reused.complete);
    assert_eq!(reused.artifact_count, 1);

    let partial = Fixture::published("partial", b"partial-artifact")?;
    let partial_reused = partial
        .reuse(false)?
        .ok_or("owned partial result should be reported")?;
    assert!(!partial_reused.complete);
    assert!(!partial_reused.memory_limited);

    // Transient memory denials leave uncached work even though all outputs
    // of the previous run can pass their independent receipt checks
    let mut manifest = read_manifest(&partial.output)?;
    insert_json_field(
        &mut manifest,
        "",
        "discovery_coverage",
        json!({"recovery": {"memory_limited_cases": 2}}),
    )?;
    write_manifest(&partial.output, &manifest)?;
    assert!(
        partial
            .reuse(true)?
            .ok_or("missing partial result")?
            .memory_limited
    );
    Ok(())
}

#[test]
fn bounded_identity_deserialization_accepts_fast_source_fingerprints() -> TestResult {
    let fixture = Fixture::new()?;
    let identity = ResultIdentity {
        kind: ResultKind::Extract,
        algorithm_version: 1,
        source: SourceIdentity::Fast(SourceFingerprint::fast(&fixture.input)?),
        settings: json!({"profile": "balanced"}),
    };
    let parsed: ResultIdentity = serde_json::from_slice(&serde_json::to_vec(&identity)?)?;
    assert_eq!(parsed, identity);

    let mut value = serde_json::to_value(&identity)?;
    *json_field_mut(&mut value, "/source/value/sample_sha256")? = json!("invalid");
    assert!(serde_json::from_value::<ResultIdentity>(value).is_err());
    Ok(())
}

#[test]
fn changed_policy_and_unowned_directory_return_actionable_errors() -> TestResult {
    let fixture = Fixture::published_complete()?;
    let mut changed = fixture.identity.clone();
    changed.settings = json!({"flows": false, "limit": 7});
    let Err(error) =
        fixture
            .inspect()?
            .reuse(&changed, Some(&fixture.input), false, &Job::new("reuse"))
    else {
        return Err("different policy must not reuse an old result".into());
    };
    let msg = error.to_string();
    assert!(msg.contains("--refresh") || msg.contains("-o"), "{msg}");

    let unowned = Fixture::new()?;
    fs::create_dir(&unowned.output)?;
    fs::write(unowned.output.join("user-data.txt"), b"keep")?;
    let Err(error) = unowned.inspect() else {
        return Err("unowned output must be rejected before input processing".into());
    };
    let msg = error.to_string();
    assert!(msg.contains("output directory"), "{msg}");
    assert!(msg.contains("choose an unused -o"), "{msg}");
    assert!(!msg.contains("--refresh"), "{msg}");
    assert_eq!(fs::read(unowned.output.join("user-data.txt"))?, b"keep");
    Ok(())
}

#[test]
fn mutated_artifact_and_strict_same_length_input_changes_are_rejected() -> TestResult {
    let fixture = Fixture::published("complete", b"original-artifact")?;
    fs::write(fixture.output.join("artifact.bin"), b"modified-artifact")?;
    assert!(fixture.reuse(false).is_err());

    let strict_fixture = Fixture::published_complete()?;
    fs::write(&strict_fixture.input, b"changed-input")?;
    assert!(strict_fixture.reuse(true).is_err());
    Ok(())
}

#[test]
fn tampered_owned_outputs_and_replaced_destinations_are_rejected() -> TestResult {
    let extra = Fixture::published_complete()?;
    fs::write(extra.output.join("unexpected.txt"), b"not-owned")?;
    assert!(extra.inspect().is_err());

    let malformed = Fixture::published_complete()?;
    fs::write(
        malformed.output.join("manifest.json"),
        b"{\"schema_version\":",
    )?;
    assert!(malformed.inspect().is_err());

    let linked = Fixture::published_complete()?;
    fs::hard_link(
        linked.output.join("artifact.bin"),
        linked.output.with_extension("linked"),
    )?;
    assert!(linked.inspect().is_err());

    #[cfg(unix)]
    {
        let sym = Fixture::published_complete()?;
        let outside = sym.output.with_extension("outside");
        fs::write(&outside, b"outside")?;
        fs::remove_file(sym.output.join("artifact.bin"))?;
        std::os::unix::fs::symlink(&outside, sym.output.join("artifact.bin"))?;
        assert!(sym.inspect().is_err());
    }

    let replaced = Fixture::published_complete()?;
    let existing = replaced.inspect()?;
    fs::rename(
        &replaced.output,
        replaced.output.with_extension("displaced"),
    )?;
    fs::create_dir(&replaced.output)?;
    assert!(
        existing
            .reuse(
                &replaced.identity,
                Some(&replaced.input),
                false,
                &Job::new("reuse")
            )
            .is_err()
    );
    Ok(())
}

#[test]
fn result_manifest_and_receipt_reject_over_limit_fields() -> TestResult {
    use crate::result_directory::{bounded::MAX_SETTINGS_ITEMS, manifest};

    let stamp = json!({
        "file": "artifact.bin", "byte_length": 16, "sha256": "a".repeat(64),
        "device_id": null, "file_id": null, "modified_seconds": null,
        "modified_nanoseconds": null, "changed_seconds": null, "changed_nanoseconds": null
    });
    let over_limit_cases: [(&str, Value); 6] = [
        (
            "/artifacts",
            json!(
                (0..=manifest::MAX_RESULT_ARTIFACTS)
                    .map(|i| json!({"file": format!("artifact-{i}.bin"), "byte_length": 1, "provenance": []}))
                    .collect::<Vec<_>>()
            ),
        ),
        ("/artifacts/0/file", json!("a".repeat(256))),
        (
            "/l2solver_result/output_files",
            json!(vec![stamp; manifest::MAX_RESULT_OUTPUT_STAMPS + 1]),
        ),
        (
            "/l2solver_result/source_sha256s",
            json!(vec!["a".repeat(64); manifest::MAX_RESULT_SOURCES + 1]),
        ),
        (
            "/l2solver_result/identity/settings",
            json!(vec![vec![false; MAX_SETTINGS_ITEMS]; 5]),
        ),
        (
            "/l2solver_result/identity/settings",
            json!(
                (0..=MAX_SETTINGS_ITEMS)
                    .map(|i| (format!("setting-{i}"), json!(true)))
                    .collect::<serde_json::Map<_, _>>()
            ),
        ),
    ];
    for (pointer, value) in over_limit_cases {
        let fixture = Fixture::published_complete()?;
        fixture.mutate_manifest(|m| set_json_field(m, pointer, value))?;
        assert_manifest_limit_error(&fixture.output, ResultKind::Extract)?;
    }

    let large_str = Fixture::published_complete()?;
    large_str.mutate_manifest(|m| {
        insert_json_field(
            m,
            "/l2solver_result/identity/settings",
            "large",
            json!("s".repeat(64 * 1024 + 1)),
        )
    })?;
    assert_manifest_limit_error(&large_str.output, ResultKind::Extract)?;

    let root = tempfile::tempdir()?;
    let output = root.path().join("refined");
    publish_refine_result(&output)?;
    let mut manifest = read_manifest(&output)?;
    set_json_field(
        &mut manifest,
        "/sources",
        json!(vec![
            json!({"byte_length": 1, "sha256": "a".repeat(64)});
            manifest::MAX_RESULT_SOURCES + 1
        ]),
    )?;
    write_manifest(&output, &manifest)?;
    assert_manifest_limit_error(&output, ResultKind::Refine)?;

    let phases = Fixture::published_complete()?;
    phases.mutate_manifest(|m| {
        let phase = json_field(m, "/l2solver_result/job/phases/0")?.clone();
        set_json_field(m, "/l2solver_result/job/phases", json!(vec![phase; 65]))
    })?;
    assert_invalid_snapshot_error(&phases.output)
}

#[test]
fn result_manifest_streaming_limits_and_identity() -> TestResult {
    let fixture = Fixture::published_complete()?;
    fixture.mutate_manifest(|m| {
        insert_json_field(
            m,
            "",
            "large_report_field",
            json!("r".repeat(2 * 1024 * 1024)),
        )
    })?;
    fixture.inspect()?;

    let root = tempfile::tempdir()?;
    let path = root.path().join("manifest.json");
    fs::write(&path, br#"{"a":1}"#)?;
    let parsed: Value = crate::result_directory::manifest::deserialize_manifest_value(
        &mut fs::File::open(&path)?,
        7,
        &Job::new("read"),
    )?;
    assert_eq!(json_field(&parsed, "/a")?.as_i64(), Some(1));
    assert!(
        crate::result_directory::manifest::deserialize_manifest_value::<Value>(
            &mut fs::File::open(&path)?,
            6,
            &Job::new("read"),
        )
        .is_err()
    );

    #[cfg(unix)]
    {
        let before = crate::result_directory::manifest::ManifestFileIdentity::from_metadata(
            &fs::File::open(&path)?.metadata()?,
        )?;
        let replacement = root.path().join("replacement.json");
        fs::write(&replacement, b"replaced")?;
        fs::rename(&replacement, &path)?;
        let after = crate::result_directory::manifest::ManifestFileIdentity::from_metadata(
            &fs::File::open(&path)?.metadata()?,
        )?;
        assert!(
            crate::result_directory::manifest::ensure_same_manifest_identity(before, after)
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn failed_cancelled_and_preexchange_refreshes_keep_previous_result_intact() -> TestResult {
    let failed = Fixture::published("complete", b"original-artifact")?;
    let before = fs::read(failed.output.join("manifest.json"))?;
    let res = failed
        .inspect()?
        .publish(&failed.identity, &Job::new("refresh"), |staging| {
            fs::write(staging.join("partial.txt"), b"unfinished")?;
            Err::<(), _>(io::Error::other("writer failed").into())
        });
    assert!(res.is_err());
    failed.assert_unchanged(&before, b"original-artifact")?;

    let cancelled = Fixture::published("complete", b"original-artifact")?;
    let before = fs::read(cancelled.output.join("manifest.json"))?;
    let job = Job::new("cancelled refresh");
    let writer_job = job.clone();
    let res = cancelled
        .inspect()?
        .publish(&cancelled.identity, &job, |staging| {
            cancelled.write_output(staging, "complete", b"replacement-artifact")?;
            writer_job.request_cancel();
            Ok(())
        });
    assert!(res.is_err());
    cancelled.assert_unchanged(&before, b"original-artifact")?;

    #[cfg(target_os = "linux")]
    {
        let pre = Fixture::published("complete", b"original-artifact")?;
        let before = fs::read(pre.output.join("manifest.json"))?;
        let destination = pre.inspect()?;
        crate::publish::test_hooks::set_before_directory_exchange(|| {
            Err(io::Error::other("injected pre-exchange failure"))
        });
        let res = destination.publish(&pre.identity, &Job::new("failed refresh"), |staging| {
            pre.write_output(staging, "complete", b"replacement-artifact")
        });
        assert!(res.is_err());
        pre.assert_unchanged(&before, b"original-artifact")?;
    }
    Ok(())
}

#[test]
fn legacy_extract_and_gzip_sidecar_lifecycle() -> TestResult {
    let legacy = Fixture::new()?;
    fs::create_dir(&legacy.output)?;
    legacy.write_output(&legacy.output, "complete", b"legacy")?;
    let Err(error) = legacy.reuse(false) else {
        return Err("legacy extraction must not be treated as a cache hit".into());
    };
    assert!(error.to_string().contains("--refresh"));

    legacy
        .inspect()?
        .publish(&legacy.identity, &Job::new("refresh"), |staging| {
            legacy.write_gzip_output(
                staging,
                "artifact.bin",
                b"refreshed-artifact",
                b"refreshed summary",
            )
        })?;
    let reused = legacy
        .reuse(true)?
        .ok_or("refreshed gzip-sidecar result should be reusable")?;
    assert!(reused.complete);
    assert!(legacy.output.join("evidence.jsonl.gz").is_file());
    assert!(!legacy.output.join("evidence.jsonl").exists());

    let gzip = Fixture::new()?;
    gzip.publish_with_gzip_evidence()?;
    let reused = gzip
        .reuse(true)?
        .ok_or("declared gzip sidecar should be reusable")?;
    assert!(reused.complete);
    assert_eq!(reused.artifact_count, 1);

    fs::write(
        gzip.output.join("evidence.jsonl"),
        b"undeclared legacy sidecar",
    )?;
    assert!(gzip.inspect().is_err());

    let overlap = Fixture::new()?;
    let res =
        overlap
            .inspect()?
            .publish(&overlap.identity, &Job::new("invalid sidecar"), |staging| {
                overlap.write_gzip_output(staging, "evidence.jsonl.gz", b"gzip-sidecar", b"summary")
            });
    assert!(res.is_err());
    assert!(!overlap.output.exists());
    Ok(())
}

#[test]
fn refine_result_identity_uses_the_ordered_manifest_source_set() -> TestResult {
    let root = tempfile::tempdir()?;
    let output = root.path().join("refined");
    let identity = publish_refine_result(&output)?;
    let reused = inspect(&output, ResultKind::Refine)?
        .reuse(&identity, None, true, &Job::new("reuse"))?
        .ok_or("an owned refine result should be available")?;
    assert!(reused.complete);
    assert_eq!(reused.artifact_count, 0);
    Ok(())
}

#[test]
fn changed_manifest_rejected_on_reuse() -> TestResult {
    for strict in [false, true] {
        for replace in [false, true] {
            let fixture = Fixture::published_complete()?;
            let inspected = fixture.inspect()?;
            let manifest = fixture.output.join("manifest.json");
            if replace {
                let replacement = fixture.output.join("replacement.json");
                fs::write(&replacement, b"{}")?;
                fs::rename(replacement, &manifest)?;
            } else {
                fs::write(&manifest, b"{}")?;
            }
            assert!(
                inspected
                    .reuse(
                        &fixture.identity,
                        Some(&fixture.input),
                        strict,
                        &Job::new("reuse")
                    )
                    .is_err(),
                "changed manifest accepted: strict={strict}, replace={replace}"
            );
        }
    }
    Ok(())
}

#[test]
fn manifest_reads_are_buffered_and_report_cancellation_or_io_error() -> TestResult {
    struct TrackedReader<R> {
        input: R,
        reads: usize,
    }
    impl<R: Read> Read for TrackedReader<R> {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            self.reads += 1;
            self.input.read(bytes)
        }
    }
    struct StopReader<R> {
        input: R,
        job: Job,
        fail: bool,
    }
    impl<R: Read> Read for StopReader<R> {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            let res = if self.fail {
                Err(io::Error::from_raw_os_error(libc::EIO))
            } else {
                self.input.read(bytes)
            };
            self.job.request_cancel();
            res
        }
    }

    let root = tempfile::tempdir()?;
    let buffered_path = root.path().join("buffered.json");
    fs::write(
        &buffered_path,
        format!("{{\"padding\":\"{}\"}}", "x".repeat(4096)),
    )?;
    let mut tracked = TrackedReader {
        input: fs::File::open(&buffered_path)?,
        reads: 0,
    };
    let value: Value = crate::result_directory::manifest::deserialize_manifest_value(
        &mut tracked,
        8192,
        &Job::new("read"),
    )?;
    assert_eq!(
        value.get("padding").and_then(Value::as_str).map(str::len),
        Some(4096)
    );
    assert!(tracked.reads < 10, "{} file reads", tracked.reads);

    let stop_path = root.path().join("manifest.json");
    fs::write(
        &stop_path,
        format!("{{\"padding\":\"{}\"}}", "x".repeat(32_768)),
    )?;
    for fail in [false, true] {
        let job = Job::new("manifest read");
        let mut input = StopReader {
            input: fs::File::open(&stop_path)?,
            job: job.clone(),
            fail,
        };
        let error = crate::result_directory::manifest::deserialize_manifest_value::<Value>(
            &mut input, 65_536, &job,
        )
        .err()
        .ok_or("interrupted manifest read succeeded")?;
        if fail {
            assert_eq!(
                error
                    .downcast_ref::<io::Error>()
                    .and_then(io::Error::raw_os_error),
                Some(libc::EIO),
                "{error}"
            );
        } else {
            assert_eq!(error.downcast_ref::<JobError>(), Some(&JobError::Cancelled));
        }
    }
    Ok(())
}

#[test]
fn manifest_inspection_and_read_respect_cancellation_and_memory_budget() -> TestResult {
    let fixture = Fixture::published_complete()?;
    let cancelled = Job::new("cancelled inspection");
    cancelled.request_cancel();
    let err = ResultDirectory::inspect(&fixture.output, ResultKind::Extract, &cancelled)
        .err()
        .ok_or("cancelled inspection succeeded")?;
    assert_eq!(err.downcast_ref::<JobError>(), Some(&JobError::Cancelled));

    let memory = MemoryBudget::new(0);
    let err = ResultDirectory::inspect(
        &fixture.output,
        ResultKind::Extract,
        &Job::with_memory_budget("inspect", &memory),
    )
    .err()
    .ok_or("manifest inspection exceeded its budget")?;
    assert!(
        matches!(
            err.downcast_ref::<MemoryError>(),
            Some(MemoryError::Limit { .. })
        ),
        "{err}"
    );
    assert_eq!(memory.snapshot()?.used_bytes, 0);

    let root = tempfile::tempdir()?;
    let path = root.path().join("manifest.json");
    fs::write(&path, br#"{"a":1}"#)?;
    let read_mem = MemoryBudget::new(0);
    let mut input = fs::File::open(path)?;
    let err = crate::result_directory::manifest::deserialize_manifest_value::<Value>(
        &mut input,
        64,
        &Job::with_memory_budget("manifest", &read_mem),
    )
    .err()
    .ok_or("manifest read exceeded its budget")?;
    assert!(matches!(
        crate::memory_error::find(err.as_ref()),
        Some(MemoryError::Limit { .. })
    ));
    assert_eq!(input.stream_position()?, 0);
    assert_eq!(read_mem.snapshot()?.used_bytes, 0);
    Ok(())
}

#[cfg(unix)]
#[test]
fn missing_destination_through_symlinked_parent_is_rejected() -> TestResult {
    let root = tempfile::tempdir()?;
    let real_parent = root.path().join("real");
    fs::create_dir(&real_parent)?;
    let linked_parent = root.path().join("linked");
    std::os::unix::fs::symlink(&real_parent, &linked_parent)?;
    assert!(inspect(&linked_parent.join("new-output"), ResultKind::Extract).is_err());
    assert_eq!(fs::read_dir(real_parent)?.count(), 0);
    Ok(())
}
