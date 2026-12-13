//! Explicit replacement preserves ownership checks even when the source changes

use super::{Fixture, TestResult};
use l2_workbench::job::{Job, JobError, Phase, PhaseOutcome, cache::SourceIdentity};
use std::{error::Error, fs, io};

#[cfg(target_os = "linux")]
fn existing_result(fixture: &Fixture, receipt: bool) -> TestResult {
    if receipt {
        fixture.publish("complete", b"existing")?;
    } else {
        fs::create_dir(&fixture.output)?;
        fixture.write_output(&fixture.output, "complete", b"existing")?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_with_exchange_hook(
    fixture: &Fixture,
    hook: impl FnOnce(Job) -> io::Result<()> + 'static,
) -> TestResult<Box<dyn Error>> {
    fixture.publish("complete", b"previous-artifact")?;
    let destination = fixture.inspect()?;
    let job = Job::new("refresh");
    let paused = job.clone();
    crate::publish::test_hooks::set_before_directory_exchange(move || hook(paused));
    destination
        .publish(&fixture.identity, &job, |staging| {
            fixture.write_output(staging, "complete", b"replacement-artifact")
        })
        .err()
        .ok_or_else(|| "publication with exchange hook unexpectedly succeeded".into())
}

#[cfg(target_os = "linux")]
#[test]
fn unsafe_manifest_cannot_authorize_refresh_or_parse() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    for receipt in [false, true] {
        for mode in [0o664, 0o646] {
            let fixture = Fixture::new()?;
            existing_result(&fixture, receipt)?;
            let manifest = fixture.output.join("manifest.json");
            let contents = fs::read(&manifest)?;
            fs::set_permissions(&manifest, fs::Permissions::from_mode(mode))?;
            let error = fixture
                .inspect()
                .err()
                .ok_or("unsafe manifest authorized refresh")?;
            assert_eq!(
                error.downcast_ref::<io::Error>().map(io::Error::kind),
                Some(io::ErrorKind::PermissionDenied),
                "receipt={receipt}, mode={mode:o}: {error}"
            );
            assert_eq!(fs::read(manifest)?, contents);
        }
    }

    let fixture = Fixture::new()?;
    fs::create_dir(&fixture.output)?;
    let manifest = fixture.output.join("manifest.json");
    fs::write(&manifest, b"invalid json")?;
    fs::set_permissions(&manifest, fs::Permissions::from_mode(0o664))?;
    let error = fixture
        .inspect()
        .err()
        .ok_or("unsafe manifest was accepted")?;
    assert_eq!(
        error.downcast_ref::<io::Error>().map(io::Error::kind),
        Some(io::ErrorKind::PermissionDenied),
        "{error}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn refresh_rechecks_manifest_after_staging() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    for receipt in [false, true] {
        let fixture = Fixture::new()?;
        existing_result(&fixture, receipt)?;
        let manifest = fixture.output.join("manifest.json");
        let contents = fs::read(&manifest)?;
        let destination = fixture.inspect()?;
        let error = destination
            .publish(&fixture.identity, &Job::new("refresh"), |staging| {
                // Model a permission change while the replacement is being prepared
                fs::set_permissions(&manifest, fs::Permissions::from_mode(0o664))?;
                fixture.write_output(staging, "complete", b"replacement")
            })
            .err()
            .ok_or("refresh accepted an unsafe manifest")?;
        assert!(error.to_string().contains("manifest.json"), "{error}");
        fixture.assert_unchanged(&contents, b"existing")?;
    }
    Ok(())
}

#[test]
fn explicit_refresh_from_another_source_replaces_atomically_or_preserves_previous() -> TestResult {
    let mut fixture = Fixture::published("complete", b"previous-artifact")?;
    fs::write(&fixture.input, b"different-capture-input")?;
    fixture.identity.source = SourceIdentity::sha256_file(&fixture.input)?;
    let destination = fixture.inspect()?;

    // Ordinary reuse cannot reinterpret the old collection as a result of the new input
    assert!(
        destination
            .reuse(
                &fixture.identity,
                Some(&fixture.input),
                false,
                &Job::new("reuse")
            )
            .is_err()
    );
    destination.publish(
        &fixture.identity,
        &Job::new("explicit refresh"),
        |staging| fixture.write_output(staging, "complete", b"replacement-artifact"),
    )?;
    assert!(fixture.reuse(true)?.is_some_and(|r| r.complete));
    assert_eq!(
        fs::read(fixture.output.join("artifact.bin"))?,
        b"replacement-artifact"
    );

    let mut failed = Fixture::published("complete", b"previous-artifact")?;
    let previous_identity = failed.identity.clone();
    let previous_manifest = fs::read(failed.output.join("manifest.json"))?;
    fs::write(&failed.input, b"different-capture-input")?;
    failed.identity.source = SourceIdentity::sha256_file(&failed.input)?;
    let result =
        failed
            .inspect()?
            .publish(&failed.identity, &Job::new("explicit refresh"), |staging| {
                failed.write_output(staging, "partial", b"unfinished-replacement")?;
                Err::<(), _>(io::Error::other("replacement computation failed").into())
            });
    assert!(result.is_err());
    failed.assert_unchanged(&previous_manifest, b"previous-artifact")?;
    // The output still has its original identity even though the input path now changed
    assert!(
        failed
            .inspect()?
            .reuse(&previous_identity, None, true, &Job::new("reuse"))?
            .is_some_and(|r| r.complete)
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn published_progress_error_names_backup_including_non_utf8_paths() -> TestResult {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    let fixture = Fixture::new()?;
    let error = run_with_exchange_hook(&fixture, |job| {
        job.finish(Phase::Publication, PhaseOutcome::Completed)
            .map_err(io::Error::other)
    })?;
    assert!(
        error.to_string().contains("previous output retained at"),
        "{error}"
    );
    let retained = fs::read_dir(fixture.root.path())?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<io::Result<Vec<_>>>()?
        .into_iter()
        .find(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with(".l2solver-"))
        })
        .ok_or("retained output was not found")?;
    assert!(error.to_string().contains(&retained.display().to_string()));
    assert_eq!(
        fs::read(retained.join("artifact.bin"))?,
        b"previous-artifact"
    );
    assert_eq!(
        crate::memory_error::find_map(error.as_ref(), |c| c.downcast_ref::<JobError>().copied()),
        Some(JobError::PhaseNotInProgress(Phase::Publication))
    );

    let mut non_utf8 = Fixture::new()?;
    let parent = non_utf8.root.path().join(OsStr::from_bytes(b"case-\xff"));
    fs::create_dir(&parent)?;
    non_utf8.output = parent.join("result");
    let error = run_with_exchange_hook(&non_utf8, |job| {
        job.finish(Phase::Publication, PhaseOutcome::Completed)
            .map_err(io::Error::other)
    })?;
    assert!(error.to_string().contains(r"case-\xFF/"), "{error}");
    let retained = fs::read_dir(&parent)?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<io::Result<Vec<_>>>()?
        .into_iter()
        .find(|path| path != &non_utf8.output)
        .ok_or("retained directory is missing")?;
    assert_eq!(
        fs::read(retained.join("artifact.bin"))?,
        b"previous-artifact"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn failed_and_cancelled_publication_with_progress_error_stay_fatal() -> TestResult {
    let fixture = Fixture::new()?;
    let error = run_with_exchange_hook(&fixture, |job| {
        job.finish(Phase::Publication, PhaseOutcome::Failed)
            .map_err(io::Error::other)?;
        Err(io::Error::other("injected publication failure"))
    })?;
    assert!(
        error.to_string().contains("injected publication failure"),
        "{error}"
    );
    assert!(error.to_string().contains("phase"), "{error}");
    assert_eq!(
        fs::read(fixture.output.join("artifact.bin"))?,
        b"previous-artifact"
    );

    let cancelled = Fixture::new()?;
    let error = run_with_exchange_hook(&cancelled, |job| {
        job.finish(Phase::Publication, PhaseOutcome::Cancelled)
            .map_err(io::Error::other)?;
        job.request_cancel();
        Err(io::Error::other(JobError::Cancelled))
    })?;
    assert!(error.is::<crate::result_directory::PublicationProgressError>());
    assert_eq!(
        crate::memory_error::find_map(error.as_ref(), |c| c.downcast_ref::<JobError>().copied()),
        Some(JobError::Cancelled),
    );
    assert_eq!(
        fs::read(cancelled.output.join("artifact.bin"))?,
        b"previous-artifact"
    );
    let options = crate::arguments::RecoveryOptions {
        quiet: true,
        ..crate::arguments::RecoveryOptions::default()
    };
    assert!(
        crate::recovery_job::run(&options, "failed cancellation", |_| Err(error)).is_err(),
        "a progress failure must not become an interrupted outcome"
    );
    Ok(())
}
