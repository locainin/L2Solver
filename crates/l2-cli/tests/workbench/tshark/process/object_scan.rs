use super::*;

#[test]
fn new_and_changed_objects_wait_for_a_second_unchanged_scan() -> Result<(), Box<dyn Error>> {
    let (_temporary, object_root, protocol_root) = temp_protocol_objects("http")?;
    let stable_path = protocol_root.join("stable.bin");
    let late_path = protocol_root.join("late.bin");
    let scan_policy = policy(
        Instant::now() + Duration::from_secs(2),
        &object_root,
        1,
        ObjectExportBudget {
            temporary_bytes: 64,
            temporary_files: 2,
        },
    );
    let mut monitor = StreamingMonitor::new(scan_policy, std::sync::Arc::default());

    // Explicit scan boundaries avoid relying on process scheduling between writes
    std::fs::write(&stable_path, b"stable")?;
    monitor.scan_objects(scan_policy)?;
    assert_eq!(monitor.stable_objects.len(), 0);

    std::fs::write(&late_path, b"late")?;
    monitor.scan_objects(scan_policy)?;
    assert_eq!(monitor.stable_objects.len(), 1);
    assert_eq!(
        monitor
            .stable_objects
            .first()
            .ok_or("stable object is missing")?
            .relative_path,
        Path::new("http/stable.bin")
    );

    // A different length invalidates the prior snapshot even on coarse filesystems
    std::fs::write(&stable_path, b"changed stable")?;
    monitor.scan_objects(scan_policy)?;
    assert_eq!(monitor.stable_objects.len(), 1);
    assert_eq!(
        monitor
            .stable_objects
            .first()
            .ok_or("late object is missing")?
            .relative_path,
        Path::new("http/late.bin")
    );

    monitor.scan_objects(scan_policy)?;
    assert_eq!(monitor.stable_objects.len(), 2);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn object_scan_unsafe_entries() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let protocol = temporary.path().join("http");
    fs::create_dir(&protocol)?;
    fs::write(protocol.join("object.bin"), b"safe")?;
    let scan_policy = policy(
        Instant::now() + Duration::from_secs(2),
        temporary.path(),
        1,
        ObjectExportBudget::default(),
    );
    let mut monitor = StreamingMonitor::new(scan_policy, std::sync::Arc::default());

    // A regular object in the expected directory is safe
    monitor.scan_objects(scan_policy)?;
    assert!(!monitor.unsafe_entries);

    // A symlink must be reported even when the directory count is correct
    let link = protocol.join("link");
    std::os::unix::fs::symlink("missing", &link)?;
    monitor.scan_objects(scan_policy)?;
    assert!(monitor.unsafe_entries);
    fs::remove_file(link)?;

    // A directory outside the declared set is unsafe even with only regular files
    let undeclared = policy(
        Instant::now() + Duration::from_secs(2),
        temporary.path(),
        0,
        ObjectExportBudget::default(),
    );
    monitor.scan_objects(undeclared)?;
    assert!(monitor.unsafe_entries);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn object_directory_types() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let directory = temporary.path().join("directory");
    let link = temporary.path().join("link");
    let file = temporary.path().join("file");
    fs::create_dir(&directory)?;
    std::os::unix::fs::symlink(&directory, &link)?;
    fs::write(&file, b"not a directory")?;

    assert!(open_tree_directory(&directory).is_ok());
    assert!(open_tree_directory(&link).is_err());
    assert!(open_tree_directory(&file).is_err());
    Ok(())
}

#[test]
fn streaming_monitor_expired_deadline() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let scan_policy = policy(
        Instant::now(),
        temporary.path(),
        0,
        ObjectExportBudget::default(),
    );
    let mut monitor = StreamingMonitor::new(scan_policy, std::sync::Arc::default());
    let mut child = std::process::Command::new("true").spawn()?;

    // Reap the child before asserting so a failed check leaves no process behind
    let result = monitor.poll(&mut child, scan_policy);
    let _status = child.wait()?;
    assert!(matches!(result, Err(ProcessError::TimedOut)));
    Ok(())
}

#[test]
fn streaming_timeout_keeps_verified_objects_and_observed_usage() -> Result<(), Box<dyn Error>> {
    let (_temporary, object_root, protocol_root) = temp_protocol_objects("http")?;
    let error = run_sh_streaming(
        "printf safe > \"$STABLE_FILE\"; printf 'timeout diagnostic' >&2; sleep 30",
        &[env_path("STABLE_FILE", &protocol_root.join("stable.bin"))],
        policy(
            Instant::now() + Duration::from_millis(300),
            &object_root,
            1,
            ObjectExportBudget {
                temporary_bytes: 64,
                temporary_files: 1,
            },
        ),
    )
    .err()
    .ok_or("the running child must reach its deadline")?;
    let ProcessError::ObjectExportTimeout(timeout) = error else {
        return Err("a streaming deadline must preserve a partial export result".into());
    };

    assert_eq!(timeout.stderr, b"timeout diagnostic");
    assert!(timeout.stderr_complete);
    assert_eq!(
        timeout.describe(),
        "TShark object export exceeded its time budget: timeout diagnostic"
    );
    assert_eq!(timeout.status, None);
    assert_eq!(timeout.usage.temporary_bytes_peak, 4);
    assert_eq!(timeout.usage.temporary_files_peak, 1);
    assert_eq!(timeout.usage.protocol_directory_count, 1);
    assert!(timeout.usage.temporary_scan_complete);
    assert_eq!(timeout.stable_objects.len(), 1);
    assert_eq!(
        timeout
            .stable_objects
            .first()
            .ok_or("stable object snapshot is missing")?
            .relative_path,
        Path::new("http/stable.bin")
    );
    Ok(())
}

struct BudgetStopCase {
    script: &'static str,
    target_env: &'static str,
    target_subpath: Option<&'static str>,
    budget: ObjectExportBudget,
    resource: ObjectExportResource,
    maximum: u64,
    exact_observed: Option<u64>,
}

fn check_budget_stops_group(case: &BudgetStopCase) -> Result<(), Box<dyn Error>> {
    let (temporary, object_root) = temp_objects()?;
    let pid_path = temporary.path().join("descendant.pid");
    let target = case
        .target_subpath
        .map_or_else(|| object_root.clone(), |name| object_root.join(name));
    let error = run_sh_streaming(
        case.script,
        &[
            env_path("PID_FILE", &pid_path),
            env_path(case.target_env, &target),
        ],
        policy(
            Instant::now() + Duration::from_secs(2),
            &object_root,
            0,
            case.budget,
        ),
    )
    .err()
    .ok_or("resource overflow must exceed the budget")?;
    let ProcessError::ObjectExportLimit(limit) = error else {
        return Err("resource overflow must return its typed limit error".into());
    };
    assert_eq!(limit.resource, case.resource);
    assert_eq!(limit.maximum, case.maximum);
    match case.exact_observed {
        Some(expected) => assert_eq!(limit.observed, expected),
        None => assert!(limit.observed > limit.maximum),
    }
    #[cfg(target_os = "linux")]
    assert_pid_stopped(&pid_path)?;
    Ok(())
}

#[test]
fn streaming_output_budget_stops_process_group() -> Result<(), Box<dyn Error>> {
    check_budget_stops_group(&BudgetStopCase {
        script: "(/bin/sh -c 'printf %s \"$$\" > \"$PID_FILE\"; chunk=$(printf %4096s \"\"); while :; do printf %s \"$chunk\" >> \"$OBJECT_FILE\"; done') & exit 0",
        target_env: "OBJECT_FILE",
        target_subpath: Some("payload.bin"),
        budget: ObjectExportBudget {
            temporary_bytes: 16 * 1024,
            temporary_files: 1,
        },
        resource: ObjectExportResource::Bytes,
        maximum: 16 * 1024,
        exact_observed: None,
    })
}

#[test]
fn partial_limit_retains_only_files_stable_across_complete_scans() -> Result<(), Box<dyn Error>> {
    let (_temporary, object_root, protocol_root) = temp_protocol_objects("http")?;
    let complete_path = protocol_root.join("complete.bin");
    let changing_path = protocol_root.join("changing.bin");
    let script = "printf safe > \"$COMPLETE_FILE\"; sleep 0.25; printf 12345678 > \"$CHANGING_FILE\"; while :; do printf 12345678 >> \"$CHANGING_FILE\"; done";
    let budget = ObjectExportBudget {
        temporary_bytes: 8,
        temporary_files: 2,
    };

    let error = run_sh_streaming(
        script,
        &[
            env_path("COMPLETE_FILE", &complete_path),
            env_path("CHANGING_FILE", &changing_path),
        ],
        policy(
            Instant::now() + Duration::from_secs(2),
            &object_root,
            1,
            budget,
        ),
    )
    .err()
    .ok_or("the changing object must exceed the temporary byte budget")?;
    let ProcessError::ObjectExportLimit(limit) = error else {
        return Err("temporary byte overflow must return its typed limit error".into());
    };

    assert_eq!(limit.resource, ObjectExportResource::Bytes);
    assert_eq!(limit.maximum, budget.temporary_bytes);
    assert!(limit.observed > limit.maximum);
    assert!(!limit.usage.temporary_scan_complete);
    assert_eq!(limit.stable_objects.len(), 1);
    assert_eq!(
        limit
            .stable_objects
            .first()
            .ok_or("stable object snapshot is missing")?
            .relative_path,
        Path::new("http/complete.bin")
    );
    assert!(
        !limit
            .stable_objects
            .iter()
            .any(|object| object.relative_path == Path::new("http/changing.bin"))
    );
    assert!(std::fs::metadata(changing_path)?.len() >= 8);
    Ok(())
}

#[test]
fn streaming_file_count_limit_stops_process_group() -> Result<(), Box<dyn Error>> {
    check_budget_stops_group(&BudgetStopCase {
        script: "(/bin/sh -c 'printf %s \"$$\" > \"$PID_FILE\"; count=0; while :; do : > \"$OBJECT_DIR/object-$count\"; count=$((count + 1)); done') & exit 0",
        target_env: "OBJECT_DIR",
        target_subpath: None,
        budget: ObjectExportBudget {
            temporary_bytes: 1024 * 1024,
            temporary_files: 1,
        },
        resource: ObjectExportResource::Files,
        maximum: 1,
        exact_observed: Some(2),
    })
}

#[test]
fn streaming_tree_entry_budget_stops_nested_directory_growth() -> Result<(), Box<dyn Error>> {
    check_budget_stops_group(&BudgetStopCase {
        script: "(/bin/sh -c 'printf %s \"$$\" > \"$PID_FILE\"; mkdir \"$OBJECT_DIR/one\"; mkdir \"$OBJECT_DIR/two\"; while :; do :; done') & exit 0",
        target_env: "OBJECT_DIR",
        target_subpath: None,
        budget: ObjectExportBudget {
            temporary_bytes: 1024,
            temporary_files: 1,
        },
        resource: ObjectExportResource::TreeEntries,
        maximum: 1,
        exact_observed: Some(2),
    })
}
