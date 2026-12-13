use super::{Fixture, ResultIdentity, TestResult, json_field_mut, read_manifest, write_manifest};
use l2_workbench::job::{
    Counter, Job,
    cache::{SourceFingerprint, SourceIdentity},
};
use serde_json::{Value, json};
use std::fs;

const SOURCE_LENGTH: usize = 256 * 1024;

fn large_source() -> TestResult<Fixture> {
    let mut fixture = Fixture::new()?;
    fs::write(&fixture.input, vec![37_u8; SOURCE_LENGTH])?;
    fixture.identity.source = SourceIdentity::sha256_file(&fixture.input)?;
    Ok(fixture)
}

fn published_large_source() -> TestResult<Fixture> {
    let fixture = large_source()?;
    fixture.publish("complete", b"published artifact")?;
    Ok(fixture)
}

fn published_fast_source() -> TestResult<(Fixture, ResultIdentity)> {
    let fixture = large_source()?;
    let mut identity = fixture.identity.clone();
    identity.source = SourceIdentity::Fast(SourceFingerprint::fast(&fixture.input)?);
    fixture
        .inspect()?
        .publish(&identity, &Job::new("publish"), |staging| {
            fixture.write_output(staging, "complete", b"published artifact")
        })?;
    Ok((fixture, identity))
}

fn identity_for_mode(fixture: &Fixture, strict: bool) -> TestResult<ResultIdentity> {
    let mut identity = fixture.identity.clone();
    if !strict {
        identity.source = SourceIdentity::Fast(SourceFingerprint::fast(&fixture.input)?);
    }
    Ok(identity)
}

fn source_read_bytes(job: &Job) -> TestResult<Option<u64>> {
    Ok(job
        .snapshot()?
        .counters
        .get(&Counter::SourceReadBytes)
        .copied())
}

#[test]
fn default_reuse_hashes_matching_sources_once_and_cancels_on_first_chunk() -> TestResult {
    let strong = published_large_source()?;
    let (fast, fast_identity) = published_fast_source()?;
    for (fixture, identity) in [(&strong, &strong.identity), (&fast, &fast_identity)] {
        let existing = fixture.inspect()?;
        let job = Job::new("source verification");
        let mut reads = Vec::new();
        assert!(
            super::super::reuse::reuse_with_source_observer(
                &existing,
                identity,
                Some(&fixture.input),
                false,
                &job,
                |n| reads.push(n),
            )?
            .is_some()
        );
        assert!(reads.iter().all(|&count| count <= 64 * 1024));
        assert_eq!(reads.iter().sum::<usize>(), SOURCE_LENGTH);
        assert_eq!(
            source_read_bytes(&job)?,
            Some(u64::try_from(SOURCE_LENGTH)?)
        );
    }

    let existing = fast.inspect()?;
    let cancel_job = Job::new("cancel source verification");
    let res = super::super::reuse::reuse_with_source_observer(
        &existing,
        &fast_identity,
        Some(&fast.input),
        false,
        &cancel_job,
        |count| {
            if count > 0 {
                cancel_job.request_cancel();
            }
        },
    );
    assert!(res.is_err() && cancel_job.is_cancelled());
    assert_eq!(source_read_bytes(&cancel_job)?, Some(64 * 1024));
    Ok(())
}

#[test]
fn inputless_reuse_requires_strong_identity() -> TestResult {
    let (fixture, identity) = published_fast_source()?;
    let existing = fixture.inspect()?;
    assert!(
        existing
            .reuse(&identity, None, false, &Job::new("reuse"))
            .is_err()
    );
    assert!(
        existing
            .reuse(&fixture.identity, None, false, &Job::new("reuse"))?
            .is_some()
    );
    let mut different = fixture.identity;
    different.source = SourceIdentity::from_sha256("0".repeat(64))?;
    assert!(
        existing
            .reuse(&different, None, false, &Job::new("reuse"))
            .is_err()
    );
    Ok(())
}

#[test]
fn strict_and_default_reuse_cancel_after_one_chunk_and_reject_changed_source() -> TestResult {
    for strict in [true, false] {
        let fixture = published_large_source()?;
        let existing = fixture.inspect()?;
        let identity = identity_for_mode(&fixture, strict)?;
        let manifest_before = fs::read(fixture.output.join("manifest.json"))?;
        let cancel_job = Job::new("cancel during source verification");
        let result = super::super::reuse::reuse_with_source_observer(
            &existing,
            &identity,
            Some(&fixture.input),
            strict,
            &cancel_job,
            |count| {
                if count > 0 {
                    cancel_job.request_cancel();
                }
            },
        );
        assert!(
            result.is_err(),
            "source hashing ignored cancellation in strict={strict}"
        );
        assert!(cancel_job.is_cancelled());
        assert_eq!(source_read_bytes(&cancel_job)?, Some(64 * 1024));
        fixture.assert_unchanged(&manifest_before, b"published artifact")?;

        let ok_job = Job::new("source verification");
        assert!(
            existing
                .reuse(&identity, Some(&fixture.input), strict, &ok_job)?
                .is_some()
        );
        assert_eq!(
            source_read_bytes(&ok_job)?,
            Some(u64::try_from(SOURCE_LENGTH)?)
        );

        fs::write(&fixture.input, vec![38_u8; SOURCE_LENGTH])?;
        let changed_job = Job::new("changed source");
        assert!(
            existing
                .reuse(&identity, Some(&fixture.input), strict, &changed_job)
                .is_err()
        );
        assert_eq!(
            source_read_bytes(&changed_job)?,
            Some(u64::try_from(SOURCE_LENGTH)?)
        );
    }
    Ok(())
}

#[test]
fn changed_fast_fingerprint_reads_full_source_once() -> TestResult {
    let (fixture, fast_identity) = published_fast_source()?;
    let bytes = fs::read(&fixture.input)?;
    fs::rename(&fixture.input, fixture.input.with_extension("previous"))?;
    fs::write(&fixture.input, bytes)?;
    let job = Job::new("source fallback");
    assert!(
        fixture
            .inspect()?
            .reuse(&fast_identity, Some(&fixture.input), false, &job)?
            .is_some()
    );
    assert_eq!(
        source_read_bytes(&job)?,
        Some(u64::try_from(SOURCE_LENGTH)?)
    );
    Ok(())
}

#[test]
fn corrupt_artifact_receipts_remain_rejected_before_reuse() -> TestResult {
    for corruption in ["missing", "duplicate", "length", "digest"] {
        let fixture = published_large_source()?;
        fixture.mutate_manifest(|manifest| match corruption {
            "missing" => {
                let stamps = json_field_mut(manifest, "/l2solver_result/output_files")?
                    .as_array_mut()
                    .ok_or("output stamps missing")?;
                stamps.retain(|s| s.get("file").and_then(Value::as_str) != Some("artifact.bin"));
                Ok(())
            }
            "duplicate" => {
                let stamps = json_field_mut(manifest, "/l2solver_result/output_files")?
                    .as_array_mut()
                    .ok_or("output stamps missing")?;
                let dup = stamps
                    .iter()
                    .find(|s| s.get("file").and_then(Value::as_str) == Some("artifact.bin"))
                    .ok_or("artifact stamp missing")?
                    .clone();
                stamps.push(dup);
                Ok(())
            }
            "length" => {
                *json_field_mut(manifest, "/artifacts/0/byte_length")? = json!(999);
                Ok(())
            }
            "digest" => {
                json_field_mut(manifest, "/artifacts/0")?
                    .as_object_mut()
                    .ok_or("artifact record missing")?
                    .insert("sha256".to_owned(), json!("a".repeat(64)));
                Ok(())
            }
            _ => Err("unknown corruption fixture".into()),
        })?;
        assert!(fixture.inspect().is_err(), "accepted {corruption} receipt");
    }
    Ok(())
}

#[test]
fn publication_uses_each_artifact_digest_when_manifest_order_differs_from_file_order() -> TestResult
{
    let fixture = Fixture::new()?;
    let job = Job::new("publish unsorted artifacts");
    fixture
        .inspect()?
        .publish(&fixture.identity, &job, |staging| {
            fixture.write_output(staging, "complete", b"first")?;
            let mut manifest = read_manifest(staging)?;
            let artifacts = json_field_mut(&mut manifest, "/artifacts")?
                .as_array_mut()
                .ok_or("artifact records missing")?;
            *artifacts = [
                ("z-last.bin", &b"last"[..]),
                ("artifact.bin", &b"first"[..]),
                ("a-first.bin", &b"start"[..]),
            ]
            .into_iter()
            .map(|(name, bytes)| {
                fs::write(staging.join(name), bytes)?;
                Ok(json!({
                    "file": name, "byte_length": bytes.len(),
                    "sha256": l2_workbench::sha256(bytes), "provenance": [],
                }))
            })
            .collect::<Result<Vec<_>, std::io::Error>>()?;
            write_manifest(staging, &manifest)
        })?;
    let reused = fixture
        .reuse(false)?
        .ok_or("published result should be reusable")?;
    assert_eq!(reused.artifact_count, 3);
    assert_eq!(job.snapshot()?.counters.get(&Counter::Bytes), Some(&7));
    Ok(())
}
