use super::super::publish;
use super::super::publish::test_hooks::{self, TestFault};
use super::support::{remember_reader_error, replace_directory, set_fault};
use std::{
    error::Error,
    fs,
    os::unix::fs::symlink,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};

#[test]
fn failed_refresh_preserves_the_existing_directory() -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let destination = root.path().join("bundle");
    publish::create_directory(&destination, |staging| {
        fs::write(staging.join("page.json"), b"old output")?;
        Ok(())
    })?;
    let prepared: publish::PreparedDirectoryReplacement =
        publish::prepare_directory_replacement(&destination)?;

    let result = replace_directory(&prepared, |staging| {
        fs::write(staging.join("page.json"), b"partial new output")?;
        Err::<(), Box<dyn Error>>("injected refresh failure".into())
    });

    let Err(error) = result else {
        return Err("failed refresh unexpectedly succeeded".into());
    };
    assert!(matches!(
        &error,
        publish::DirectoryPublishError::BeforePublication(_)
    ));
    assert_eq!(fs::read(destination.join("page.json"))?, b"old output");
    assert_eq!(fs::read_dir(root.path())?.count(), 1);
    Ok(())
}

#[test]
fn replacement_rejects_a_changed_target_before_running_writer() -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let destination = root.path().join("bundle");
    let moved = root.path().join("checked-old-output");
    let foreign = root.path().join("foreign.txt");
    fs::write(&foreign, b"foreign target")?;
    publish::create_directory(&destination, |staging| {
        fs::write(staging.join("page.json"), b"old output")?;
        Ok(())
    })?;
    let prepared = publish::prepare_directory_replacement(&destination)?;
    fs::rename(&destination, &moved)?;
    symlink(&foreign, &destination)?;
    let mut writer_called = false;

    let result = replace_directory(&prepared, |_| {
        writer_called = true;
        Ok(())
    });

    assert!(result.is_err(), "changed target must stop replacement");
    assert!(
        !writer_called,
        "changed target must stop before staging work"
    );
    assert!(fs::symlink_metadata(&destination)?.file_type().is_symlink());
    assert_eq!(fs::read(moved.join("page.json"))?, b"old output");
    assert_eq!(fs::read(&foreign)?, b"foreign target");
    assert_eq!(fs::read_dir(root.path())?.count(), 3);
    Ok(())
}

#[test]
fn refresh_exposes_only_complete_old_or_new_directory_contents() -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let destination = root.path().join("bundle");
    publish::create_directory(&destination, |staging| {
        fs::write(staging.join("payload"), b"old complete payload")?;
        Ok(())
    })?;
    let prepared = publish::prepare_directory_replacement(&destination)?;
    let running = Arc::new(AtomicBool::new(true));
    let read_errors = Arc::new(Mutex::new(Vec::new()));
    let reader_running = Arc::clone(&running);
    let reader_errors = Arc::clone(&read_errors);
    let reader_path = destination.join("payload");
    let reader = thread::spawn(move || {
        while reader_running.load(Ordering::Acquire) {
            match fs::read(&reader_path) {
                Ok(payload)
                    if payload == b"old complete payload" || payload == b"new complete payload" => {
                }
                Ok(payload) => {
                    remember_reader_error(&reader_errors, format!("partial payload: {payload:?}"));
                }
                Err(error) => remember_reader_error(&reader_errors, error.to_string()),
            }
        }
    });

    replace_directory(&prepared, |staging| {
        fs::write(staging.join("payload"), b"new complete payload")?;
        Ok(())
    })?;
    running.store(false, Ordering::Release);
    reader.join().map_err(|_| "directory reader panicked")?;

    let no_reader_errors = {
        let errors = read_errors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        errors.is_empty()
    };
    assert!(
        no_reader_errors,
        "refresh readers observed an incomplete output"
    );
    assert_eq!(
        fs::read(destination.join("payload"))?,
        b"new complete payload"
    );
    Ok(())
}

#[test]
fn refresh_keeps_late_files() -> Result<(), Box<dyn Error>> {
    use std::os::fd::AsRawFd;

    let root = tempfile::tempdir()?;
    let destination = root.path().join("bundle");
    publish::create_directory(&destination, |staging| {
        fs::write(staging.join("payload"), b"old output")?;
        Ok(())
    })?;
    let held_directory = fs::File::open(&destination)?;
    let prepared = publish::prepare_directory_replacement(&destination)?;
    let note = destination.join("late-note");
    test_hooks::set_before_directory_exchange(move || fs::write(note, b"important note"));

    replace_directory(&prepared, |staging| {
        fs::write(staging.join("payload"), b"new output")?;
        Ok(())
    })?;

    let retained = fs::read_dir(root.path())?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .find(|path| path != &destination)
        .ok_or("the displaced directory was removed")?;
    assert_eq!(fs::read(destination.join("payload"))?, b"new output");
    assert_eq!(fs::read(retained.join("payload"))?, b"old output");
    assert_eq!(fs::read(retained.join("late-note"))?, b"important note");

    // A writer may keep the old directory open across the exchange
    let held_path = format!("/proc/self/fd/{}/after-refresh", held_directory.as_raw_fd());
    fs::write(held_path, b"still open")?;
    assert_eq!(fs::read(retained.join("after-refresh"))?, b"still open");
    Ok(())
}

#[test]
fn repeated_refresh_retains_each_generation() -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let destination = root.path().join("bundle");
    publish::create_directory(&destination, |staging| {
        fs::write(staging.join("payload"), b"first")?;
        Ok(())
    })?;
    let first = publish::prepare_directory_replacement(&destination)?;
    let ((), first_backup) = publish::replace_directory_with_precommit(
        &first,
        |staging| {
            fs::write(staging.join("payload"), b"second")?;
            Ok(())
        },
        || Ok(()),
    )?;
    let second = publish::prepare_directory_replacement(&destination)?;
    let ((), second_backup) = publish::replace_directory_with_precommit(
        &second,
        |staging| {
            fs::write(staging.join("payload"), b"third")?;
            Ok(())
        },
        || Ok(()),
    )?;

    assert_ne!(first_backup, second_backup);
    assert_eq!(fs::read(first_backup.join("payload"))?, b"first");
    assert_eq!(fs::read(second_backup.join("payload"))?, b"second");
    assert_eq!(fs::read(destination.join("payload"))?, b"third");
    Ok(())
}

#[test]
fn unsupported_exchange_preserves_existing_directory() -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let destination = root.path().join("bundle");
    publish::create_directory(&destination, |staging| {
        fs::write(staging.join("page.json"), b"old output")?;
        Ok(())
    })?;
    let prepared = publish::prepare_directory_replacement(&destination)?;
    set_fault(TestFault::UnsupportedDirectoryExchange);

    let result = replace_directory(&prepared, |staging| {
        fs::write(staging.join("page.json"), b"new output")?;
        Ok(())
    });

    let Err(error) = result else {
        return Err("unsupported exchange unexpectedly succeeded".into());
    };
    assert!(matches!(
        &error,
        publish::DirectoryPublishError::BeforePublication(_)
    ));
    assert!(error.to_string().contains("RENAME_EXCHANGE"));
    assert_eq!(fs::read(destination.join("page.json"))?, b"old output");
    assert_eq!(fs::read_dir(root.path())?.count(), 1);
    Ok(())
}

#[test]
fn refresh_race_keeps_foreign_symlink_at_reported_path() -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let destination = root.path().join("bundle");
    let moved = root.path().join("checked-old-output");
    let foreign = root.path().join("foreign.txt");
    fs::write(&foreign, b"foreign target")?;
    publish::create_directory(&destination, |staging| {
        fs::write(staging.join("page.json"), b"old output")?;
        Ok(())
    })?;
    let prepared = publish::prepare_directory_replacement(&destination)?;
    let raced_destination = destination.clone();
    let raced_moved = moved.clone();
    let raced_foreign = foreign.clone();
    test_hooks::set_before_directory_exchange(move || {
        fs::rename(&raced_destination, &raced_moved)?;
        symlink(&raced_foreign, &raced_destination)
    });

    let result = replace_directory(&prepared, |staging| {
        fs::write(staging.join("page.json"), b"new output")?;
        Ok(())
    });

    let Err(error) = result else {
        return Err("racing destination replacement unexpectedly succeeded".into());
    };
    let publish::DirectoryPublishError::PublishedReplacementUncertain { retained_path, .. } =
        &error
    else {
        return Err(format!("wrong race error: {error}").into());
    };
    assert!(
        retained_path.exists(),
        "displaced foreign entry must be retained"
    );
    assert!(
        fs::symlink_metadata(retained_path)?
            .file_type()
            .is_symlink(),
        "foreign symlink must not be followed or removed"
    );
    assert_eq!(fs::read(&foreign)?, b"foreign target");
    assert_eq!(fs::read(destination.join("page.json"))?, b"new output");
    assert_eq!(fs::read(moved.join("page.json"))?, b"old output");
    Ok(())
}

#[test]
fn retained_race_path_tracks_a_renamed_held_parent() -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let parent = root.path().join("parent");
    let moved_parent = root.path().join("moved-parent");
    let destination = parent.join("bundle");
    let moved_destination = moved_parent.join("bundle");
    let moved_old = moved_parent.join("checked-old-output");
    let foreign = root.path().join("foreign.txt");
    fs::create_dir(&parent)?;
    fs::write(&foreign, b"foreign target")?;
    publish::create_directory(&destination, |staging| {
        fs::write(staging.join("page.json"), b"old output")?;
        Ok(())
    })?;
    let prepared = publish::prepare_directory_replacement(&destination)?;
    let raced_parent = parent.clone();
    let raced_moved_parent = moved_parent.clone();
    let raced_destination = moved_destination.clone();
    let raced_old = moved_old.clone();
    let raced_foreign = foreign.clone();
    test_hooks::set_before_directory_exchange(move || {
        fs::rename(&raced_parent, &raced_moved_parent)?;
        fs::create_dir(&raced_parent)?;
        fs::rename(&raced_destination, &raced_old)?;
        symlink(&raced_foreign, &raced_destination)
    });

    let result = replace_directory(&prepared, |staging| {
        fs::write(staging.join("page.json"), b"new output")?;
        Ok(())
    });

    let Err(publish::DirectoryPublishError::PublishedReplacementUncertain {
        retained_path, ..
    }) = result
    else {
        return Err("racing parent rename did not report retained publication state".into());
    };
    assert!(retained_path.starts_with(&moved_parent));
    assert!(
        fs::symlink_metadata(&retained_path)?
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        fs::read(moved_destination.join("page.json"))?,
        b"new output"
    );
    assert_eq!(fs::read(moved_old.join("page.json"))?, b"old output");
    assert_eq!(fs::read(&foreign)?, b"foreign target");
    assert_eq!(fs::read_dir(parent)?.count(), 0);
    Ok(())
}

#[test]
fn replacement_sync_failure_reports_uncertainty_after_atomic_commit() -> Result<(), Box<dyn Error>>
{
    let root = tempfile::tempdir()?;
    let destination = root.path().join("bundle");
    publish::create_directory(&destination, |staging| {
        fs::write(staging.join("page.json"), b"old output")?;
        Ok(())
    })?;
    let prepared = publish::prepare_directory_replacement(&destination)?;
    set_fault(TestFault::DirectorySync);

    let result = replace_directory(&prepared, |staging| {
        fs::write(staging.join("page.json"), b"new output")?;
        Ok(())
    });

    let Err(error) = result else {
        return Err("injected directory sync failure unexpectedly succeeded".into());
    };
    assert!(matches!(
        &error,
        publish::DirectoryPublishError::PublishedDurabilityUncertain(_)
    ));
    assert!(error.to_string().contains("blind retry is unsafe"));
    assert!(error.to_string().contains("previous output retained at"));
    assert_eq!(fs::read(destination.join("page.json"))?, b"new output");
    let retained = fs::read_dir(root.path())?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .find(|path| path != &destination)
        .ok_or("previous output was not retained")?;
    assert_eq!(fs::read(retained.join("page.json"))?, b"old output");
    Ok(())
}

#[test]
fn sync_error_names_non_utf8_backup() -> Result<(), Box<dyn Error>> {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    let root = tempfile::tempdir()?;
    let parent = root.path().join(OsStr::from_bytes(b"case-\xff"));
    fs::create_dir(&parent)?;
    let destination = parent.join("bundle");
    publish::create_directory(&destination, |staging| {
        fs::write(staging.join("payload"), b"old output")?;
        Ok(())
    })?;
    let prepared = publish::prepare_directory_replacement(&destination)?;
    set_fault(TestFault::DirectorySync);
    let error = replace_directory(&prepared, |staging| {
        fs::write(staging.join("payload"), b"new output")?;
        Ok(())
    })
    .err()
    .ok_or("sync failure was not reported")?;
    assert!(error.to_string().contains(r"case-\xFF/"), "{error}");
    let retained = fs::read_dir(&parent)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .find(|path| path != &destination)
        .ok_or("retained directory is missing")?;
    assert_eq!(fs::read(retained.join("payload"))?, b"old output");
    Ok(())
}
