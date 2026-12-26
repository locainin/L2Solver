use super::*;

#[test]
fn cancelled_object_export_preserves_the_job_cancellation_type() -> Result<(), Box<dyn Error>> {
    let error = super::super::resolve_object_export(
        Err(super::super::process::ProcessError::Cancelled),
        Path::new("unused-object-root"),
        Path::new("unused-partial-root"),
        &[],
        deadline(),
        None,
        None,
    )
    .err()
    .ok_or("cancelled object export unexpectedly succeeded")?;
    assert_eq!(
        error.downcast_ref::<l2_workbench::job::JobError>(),
        Some(&l2_workbench::job::JobError::Cancelled)
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn partial_snapshot_keeps_only_unchanged_regular_files() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::symlink;

    let (temporary, object_root, protocol_root) = http_fixture()?;
    let complete_path = protocol_root.join("complete.bin");
    let changed_path = protocol_root.join("changed.bin");
    let replaced_path = protocol_root.join("replaced.bin");
    fs::write(&complete_path, b"complete object")?;
    fs::write(&changed_path, b"before")?;
    fs::write(&replaced_path, b"original regular file")?;

    let stable_objects = [
        stable_object(&object_root, &complete_path)?,
        stable_object(&object_root, &changed_path)?,
        stable_object(&object_root, &replaced_path)?,
        StableObject {
            relative_path: PathBuf::from("../outside.bin"),
            snapshot: stable_object(&object_root, &complete_path)?.snapshot,
        },
    ];
    fs::write(&changed_path, b"changed while export stopped")?;
    fs::remove_file(&replaced_path)?;
    symlink(&complete_path, &replaced_path)?;

    let snapshot = retain_stable_objects(
        &object_root,
        &temporary.path().join("partial-objects"),
        &stable_objects,
        &[(String::from("http"), protocol_root)],
        deadline(),
        None,
    )?;

    assert!(snapshot.omitted_unstable);
    assert_eq!(snapshot.directories.len(), 1);
    let (protocol, snapshot_directory) = snapshot
        .directories
        .first()
        .ok_or("partial snapshot directory is missing")?;
    assert_eq!(protocol, "http");
    assert_eq!(
        fs::read(snapshot_directory.join("complete.bin"))?,
        b"complete object"
    );
    assert!(!snapshot_directory.join("changed.bin").exists());
    assert!(!snapshot_directory.join("replaced.bin").exists());
    assert_eq!(fs::read_link(&replaced_path)?, complete_path);
    assert_eq!(fs::read_dir(snapshot_directory)?.count(), 1);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn snapshot_copies_across_filesystems() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::MetadataExt;

    let temporary_objects = tempfile::tempdir_in("/dev/shm")?;
    let temporary_snapshot = tempfile::tempdir_in(".")?;
    assert_ne!(
        temporary_objects.path().metadata()?.dev(),
        temporary_snapshot.path().metadata()?.dev(),
        "the test requires separate filesystems"
    );
    let object_root = temporary_objects.path();
    let protocol_root = object_root.join("http");
    fs::create_dir(&protocol_root)?;
    let object = protocol_root.join("object.bin");
    fs::write(&object, b"tmpfs object")?;
    let snapshot = retain_stable_objects(
        object_root,
        &temporary_snapshot.path().join("objects"),
        &[stable_object(object_root, &object)?],
        &[(String::from("http"), protocol_root)],
        deadline(),
        None,
    )?;

    assert!(!snapshot.omitted_unstable);
    let (_, directory) = snapshot.directories.first().ok_or("snapshot missing")?;
    assert_eq!(fs::read(directory.join("object.bin"))?, b"tmpfs object");
    assert_eq!(fs::read(object)?, b"tmpfs object");
    Ok(())
}

#[cfg(unix)]
#[test]
fn snapshot_deadline_and_cancellation() -> Result<(), Box<dyn Error>> {
    let (temporary, object_root, protocol_root) = http_fixture()?;
    let object = protocol_root.join("object.bin");
    fs::write(&object, b"stable object")?;
    let stable = stable_object(&object_root, &object)?;
    let allowed = [(String::from("http"), protocol_root)];
    let expired = retain_stable_objects(
        &object_root,
        &temporary.path().join("expired"),
        std::slice::from_ref(&stable),
        &allowed,
        Instant::now(),
        None,
    )?;
    assert!(expired.deadline_reached);
    assert_eq!(expired.directories, Vec::new());
    assert_eq!(fs::read(&object)?, b"stable object");

    let job = l2_workbench::job::Job::new("cancelled object copy");
    job.request_cancel();
    let error = retain_stable_objects(
        &object_root,
        &temporary.path().join("cancelled"),
        &[stable],
        &allowed,
        deadline(),
        Some(&job),
    )
    .err()
    .ok_or("cancelled snapshot unexpectedly succeeded")?;
    assert_eq!(
        error.downcast_ref::<l2_workbench::job::JobError>(),
        Some(&l2_workbench::job::JobError::Cancelled)
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn snapshot_disk_full() -> Result<(), Box<dyn Error>> {
    let mut source = fs::File::open("/dev/zero")?;
    let mut destination = fs::OpenOptions::new().write(true).open("/dev/full")?;
    let error = super::super::copy_object_data(&mut source, &mut destination, 1, deadline(), None)
        .err()
        .ok_or("full destination unexpectedly accepted output")?;
    assert_eq!(
        error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::raw_os_error),
        Some(libc::ENOSPC)
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn expired_snapshot_is_partial() -> Result<(), Box<dyn Error>> {
    let (temporary, root, protocol) = http_fixture()?;
    let object = protocol.join("object.bin");
    fs::write(&object, b"finished")?;
    let result = resolve_http(
        Ok(ok_stream(
            b"",
            false,
            vec![stable_object(&root, &object)?],
            false,
            None,
        )),
        &root,
        &temporary.path().join("snapshot"),
        protocol,
        Instant::now(),
        Some(&clean_scope()),
    )?;
    assert_eq!(result.status, super::super::ObjectExportStatus::Partial);
    assert_eq!(result.directories, Vec::new());
    assert_eq!(
        result.issues,
        ["TShark object snapshot stopped at its time budget; remaining objects were omitted"]
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn scope_with(mutate: impl FnOnce(&mut ScopeUsage)) -> Result<ScopeReceipt, Box<dyn Error>> {
    let mut receipt = clean_scope();
    mutate(receipt.usage.as_mut().ok_or("scope usage missing")?);
    Ok(receipt)
}

#[cfg(target_os = "linux")]
fn scope_result(
    receipt: Option<ScopeReceipt>,
) -> Result<(super::super::ObjectExportStatus, Vec<String>), Box<dyn Error>> {
    let (temporary, root, protocol) = http_fixture()?;
    let object = protocol.join("object.bin");
    fs::write(&object, b"finished")?;
    let result = resolve_http(
        Ok(ok_stream(
            b"",
            false,
            vec![stable_object(&root, &object)?],
            false,
            receipt,
        )),
        &root,
        &temporary.path().join("snapshot"),
        protocol,
        deadline(),
        receipt.as_ref(),
    )?;
    let (_, directory) = result.directories.first().ok_or("snapshot missing")?;
    assert_eq!(fs::read(directory.join("object.bin"))?, b"finished");
    Ok((result.status, result.issues))
}

#[cfg(target_os = "linux")]
#[test]
fn scope_resource_limits() -> Result<(), Box<dyn Error>> {
    use l2_workbench::job::CgroupMemoryEvents;

    let cases = [
        (
            "memory pressure",
            CgroupMemoryEvents {
                high: 1,
                max: 1,
                ..CgroupMemoryEvents::default()
            },
            0,
            false,
        ),
        (
            "out of memory",
            CgroupMemoryEvents {
                oom: 1,
                ..CgroupMemoryEvents::default()
            },
            0,
            true,
        ),
        (
            "OOM kill",
            CgroupMemoryEvents {
                oom_kill: 1,
                ..CgroupMemoryEvents::default()
            },
            0,
            true,
        ),
        ("task limit", CgroupMemoryEvents::default(), 1, true),
    ];
    for (name, events, task_events, partial) in cases {
        let receipt = scope_with(|usage| {
            usage.memory_events = Some(events);
            usage.tasks_max_events = Some(task_events);
        })?;
        let (status, issues) = scope_result(Some(receipt))?;
        let expected = if partial {
            super::super::ObjectExportStatus::Partial
        } else {
            super::super::ObjectExportStatus::Complete
        };
        assert_eq!(status, expected, "{name}");
        assert_eq!(issues.is_empty(), !partial, "{name}");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn scope_counter_availability() -> Result<(), Box<dyn Error>> {
    let receipts = [
        None,
        Some(scope_with(|usage| usage.memory_events = None)?),
        Some(scope_with(|usage| usage.tasks_max_events = None)?),
        Some(scope_with(|usage| usage.observed_after_stop = false)?),
    ];
    for receipt in receipts {
        let (status, issues) = scope_result(receipt)?;
        assert_eq!(status, super::super::ObjectExportStatus::Partial);
        assert!(
            issues
                .iter()
                .any(|issue| issue.contains("resource event counters unavailable"))
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn frozen_scope_counters() -> Result<(), Box<dyn Error>> {
    let receipt = scope_with(|usage| {
        usage.observed_after_stop = false;
        usage.observed_while_frozen = true;
    })?;
    let (status, issues) = scope_result(Some(receipt))?;
    assert_eq!(status, super::super::ObjectExportStatus::Complete);
    assert_eq!(issues, Vec::<String>::new());
    Ok(())
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug)]
enum StopCause {
    FailedExit,
    Limit,
    Timeout,
}

#[cfg(unix)]
impl StopCause {
    fn output(
        self,
        usage: super::super::ObjectExportUsage,
        stable: StableObject,
    ) -> (
        Result<super::super::process::StreamOutput, super::super::process::ProcessError>,
        String,
    ) {
        use super::super::super::budget::{ObjectExportLimit, ObjectExportResource};
        use std::os::unix::process::ExitStatusExt;

        match self {
            Self::FailedExit => {
                let status = std::process::ExitStatus::from_raw(7 << 8);
                let mut stream = ok_stream(b"export denied", false, vec![stable], false, None);
                stream.status = status;
                stream.object_usage = usage;
                (
                    Ok(stream),
                    format!("TShark object export failed with exit status {status}: export denied"),
                )
            }
            Self::Limit => (
                Err(super::super::process::ProcessError::ObjectExportLimit(
                    ObjectExportLimit {
                        resource: ObjectExportResource::Bytes,
                        maximum: 8,
                        observed: 30,
                        usage,
                        stable_objects: vec![stable],
                    },
                )),
                String::from(concat!(
                    "`TShark` object export stopped after observing temporary bytes above its budget of 8 ",
                    "(observed 30; tree-entry limits stop at the first extra entry, while byte and file totals may overshoot between scans)"
                )),
            ),
            Self::Timeout => (
                Err(super::super::process::ProcessError::ObjectExportTimeout(
                    super::super::process::ObjectExportTimeout {
                        stderr: b"timeout diagnostic".to_vec(),
                        stderr_truncated: false,
                        stderr_complete: true,
                        status: None,
                        usage,
                        stable_objects: vec![stable],
                    },
                )),
                String::from("TShark object export exceeded its time budget: timeout diagnostic"),
            ),
        }
    }
}

#[cfg(unix)]
#[test]
fn partial_export_receipt() -> Result<(), Box<dyn Error>> {
    for stop in [StopCause::FailedExit, StopCause::Limit, StopCause::Timeout] {
        let (temporary, object_root, protocol_root) = http_fixture()?;
        let stable_path = protocol_root.join("stable.bin");
        let unfinished_path = protocol_root.join("unfinished.bin");
        fs::write(&stable_path, b"stable object")?;
        fs::write(&unfinished_path, b"unfinished object")?;
        let stable = stable_object(&object_root, &stable_path)?;
        let usage = super::super::ObjectExportUsage {
            temporary_bytes_peak: 30,
            temporary_files_peak: 2,
            temporary_tree_entries_peak: 3,
            protocol_directory_count: 1,
            temporary_scan_complete: !matches!(stop, StopCause::Limit),
        };
        let (output, cause) = stop.output(usage, stable);

        let partial = resolve_http(
            output,
            &object_root,
            &temporary.path().join("partial-objects"),
            protocol_root.clone(),
            deadline(),
            Some(&clean_scope()),
        )?;

        assert_eq!(
            partial.status,
            super::super::ObjectExportStatus::Partial,
            "{stop:?}"
        );
        assert_eq!(partial.usage, usage, "{stop:?}");
        assert_eq!(partial.issues, vec![cause], "{stop:?}");
        assert_eq!(partial.directories.len(), 1, "{stop:?}");
        let (protocol, snapshot_directory) = partial
            .directories
            .first()
            .ok_or("partial snapshot directory is missing")?;
        assert_eq!(protocol, "http", "{stop:?}");
        assert_ne!(snapshot_directory, &protocol_root, "{stop:?}");
        assert_eq!(
            fs::read(snapshot_directory.join("stable.bin"))?,
            b"stable object",
            "{stop:?}"
        );
        assert!(
            !snapshot_directory.join("unfinished.bin").exists(),
            "{stop:?}"
        );
        assert_eq!(
            fs::read(&unfinished_path)?,
            b"unfinished object",
            "{stop:?}"
        );
        assert_eq!(
            fs::read(protocol_root.join("stable.bin"))?,
            b"stable object",
            "{stop:?}"
        );
    }
    Ok(())
}
