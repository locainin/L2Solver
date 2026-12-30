use super::super::publish;
use super::super::publish::test_hooks::TestFault;
use super::support::set_fault;
use std::{
    error::Error,
    fs,
    io::Read,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    sync::Arc,
    thread,
};

#[test]
fn publishes_complete_directory() -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let destination = root.path().join("bundle");
    publish::check_new_directory_destination(&destination)?;
    publish::create_directory(&destination, |staging| {
        fs::write(staging.join("page.json"), b"evidence")?;
        Ok(())
    })?;
    assert!(publish::check_new_directory_destination(&destination).is_err());
    assert_eq!(fs::read(destination.join("page.json"))?, b"evidence");
    let repeated = publish::create_directory(&destination, |staging| {
        fs::write(staging.join("page.json"), b"replacement")?;
        Ok(())
    });
    assert!(repeated.is_err());
    assert_eq!(fs::read(destination.join("page.json"))?, b"evidence");
    assert_eq!(fs::read_dir(root.path())?.count(), 1);
    Ok(())
}

#[test]
fn existing_destination_skips_expensive_writer() -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let destination = root.path().join("bundle");
    fs::create_dir(&destination)?;
    fs::write(destination.join("page.json"), b"existing")?;
    let mut writer_called = false;

    let result = publish::create_directory(&destination, |_| {
        writer_called = true;
        Ok(())
    });

    assert!(result.is_err(), "existing destination must be rejected");
    assert!(
        !writer_called,
        "existing output must be rejected before staging work"
    );
    assert_eq!(fs::read(destination.join("page.json"))?, b"existing");
    assert_eq!(fs::read_dir(root.path())?.count(), 1);
    Ok(())
}

#[test]
fn precommit_failure_leaves_new_directory_unpublished() -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let destination = root.path().join("bundle");
    let mut writer_called = false;

    let result = publish::create_directory_with_precommit(
        &destination,
        |staging| {
            writer_called = true;
            fs::write(staging.join("page.json"), b"complete staged output")?;
            Ok(())
        },
        || Err(std::io::Error::other("cancel before publish").into()),
    );

    assert!(matches!(
        result,
        Err(publish::DirectoryPublishError::BeforePublication(_))
    ));
    assert!(writer_called);
    assert!(!destination.exists());
    assert_eq!(fs::read_dir(root.path())?.count(), 0);
    Ok(())
}

#[test]
fn prepared_directory_opens_files_without_following_links_and_inventories_entries()
-> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let destination = root.path().join("bundle");
    let foreign = root.path().join("outside.txt");
    fs::create_dir(&destination)?;
    fs::create_dir(destination.join("nested"))?;
    fs::write(destination.join("manifest.json"), b"{\"ok\":true}")?;
    fs::write(destination.join("nested/payload"), b"nested bytes")?;
    fs::write(&foreign, b"outside bytes")?;
    symlink(&foreign, destination.join("outside-link"))?;
    let prepared = publish::prepare_directory_replacement(&destination)?;

    let mut manifest = prepared.open_file("manifest.json")?;
    let metadata = manifest.metadata()?;
    prepared.verify_file_permissions(
        &manifest,
        metadata.uid(),
        metadata.mode(),
        "manifest.json",
    )?;
    let mut manifest_bytes = Vec::new();
    manifest.read_to_end(&mut manifest_bytes)?;
    assert_eq!(manifest_bytes, b"{\"ok\":true}");
    assert!(prepared.open_file("outside-link").is_err());
    assert!(prepared.open_file("../outside.txt").is_err());
    let entries = prepared.entries(8)?;
    assert!(entries.iter().any(|entry| {
        entry.relative_path == std::path::Path::new("nested")
            && entry.kind == publish::DirectoryEntryKind::Directory
    }));
    assert!(
        !entries
            .iter()
            .any(|entry| entry.relative_path == std::path::Path::new("nested/payload"))
    );
    assert!(entries.iter().any(|entry| {
        entry.relative_path == std::path::Path::new("outside-link")
            && entry.kind == publish::DirectoryEntryKind::Symlink
    }));
    assert_eq!(fs::read(&foreign)?, b"outside bytes");
    manifest.set_permissions(fs::Permissions::from_mode(0o664))?;
    let metadata = manifest.metadata()?;
    assert_eq!(
        prepared
            .verify_file_permissions(&manifest, metadata.uid(), metadata.mode(), "manifest.json")
            .err()
            .map(|error| error.kind()),
        Some(std::io::ErrorKind::PermissionDenied)
    );
    Ok(())
}

#[test]
fn prepared_directory_rejects_a_symlink_destination() -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let target = root.path().join("target");
    let destination = root.path().join("bundle");
    fs::create_dir(&target)?;
    fs::write(target.join("page.json"), b"target")?;
    symlink(&target, &destination)?;

    assert!(publish::prepare_directory_replacement(&destination).is_err());
    assert!(fs::symlink_metadata(&destination)?.file_type().is_symlink());
    assert_eq!(fs::read(target.join("page.json"))?, b"target");
    Ok(())
}

#[test]
fn concurrent_new_directory_publication_never_replaces_the_winner() -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let destination = root.path().join("bundle");
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let mut workers = Vec::new();

    for payload in [b"first".as_slice(), b"second".as_slice()] {
        let destination = destination.clone();
        let barrier = Arc::clone(&barrier);
        let payload = payload.to_vec();
        workers.push(thread::spawn(move || {
            publish::create_directory(&destination, |staging| {
                barrier.wait();
                fs::write(staging.join("payload"), payload)?;
                Ok(())
            })
            .is_ok()
        }));
    }

    let successes = workers
        .into_iter()
        .map(|worker| worker.join().map_err(|_| "publisher thread panicked"))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(successes.iter().filter(|success| **success).count(), 1);
    let payload = fs::read(destination.join("payload"))?;
    assert!(payload == b"first" || payload == b"second");
    assert_eq!(fs::read_dir(root.path())?.count(), 1);
    Ok(())
}

#[test]
fn raced_symlink_is_not_followed_or_replaced_during_new_publication() -> Result<(), Box<dyn Error>>
{
    let root = tempfile::tempdir()?;
    let destination = root.path().join("bundle");
    let foreign = root.path().join("foreign.txt");
    fs::write(&foreign, b"foreign target")?;

    let result = publish::create_directory(&destination, |staging| {
        fs::write(staging.join("payload"), b"new output")?;
        symlink(&foreign, &destination)?;
        Ok(())
    });

    let error = result
        .err()
        .ok_or("a raced symlink must block publication")?;
    let message = error.to_string();
    assert!(message.contains("appeared during publication"), "{message}");
    assert!(message.contains("bundle"), "{message}");
    assert!(fs::symlink_metadata(&destination)?.file_type().is_symlink());
    assert_eq!(fs::read(&foreign)?, b"foreign target");
    assert_eq!(fs::read_dir(root.path())?.count(), 2);
    Ok(())
}

#[test]
fn failure_cleans_staging() -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let destination = root.path().join("bundle");
    let result = publish::create_directory(&destination, |staging| {
        fs::write(staging.join("page.json"), b"partial")?;
        Err::<(), Box<dyn Error>>("injected write failure".into())
    });
    let Err(error) = result else {
        return Err("write failure unexpectedly published".into());
    };
    assert!(matches!(
        &error,
        publish::DirectoryPublishError::BeforePublication(_)
    ));
    let Some(source) = error.source() else {
        return Err("write error source is missing".into());
    };
    assert_eq!(source.to_string(), "injected write failure");
    assert!(!destination.exists());
    assert_eq!(fs::read_dir(root.path())?.count(), 0);
    Ok(())
}

#[test]
fn sync_failure_keeps_output() -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let destination = root.path().join("bundle");
    set_fault(TestFault::DirectorySync);

    let result = publish::create_directory(&destination, |staging| {
        fs::write(staging.join("page.json"), b"complete")?;
        Ok(())
    });
    let Err(error) = result else {
        return Err("directory sync failure unexpectedly succeeded".into());
    };

    assert!(matches!(
        &error,
        publish::DirectoryPublishError::PublishedDurabilityUncertain(_)
    ));
    assert!(error.to_string().contains("blind retry is unsafe"));
    let Some(source) = error.source() else {
        return Err("directory sync error source is missing".into());
    };
    assert_eq!(source.to_string(), "injected output-directory sync failure");
    assert_eq!(fs::read(destination.join("page.json"))?, b"complete");
    assert_eq!(fs::read_dir(root.path())?.count(), 1);
    Ok(())
}

#[test]
fn parent_rename_stays_bound() -> Result<(), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    let parent = root.path().join("parent");
    let moved = root.path().join("moved");
    fs::create_dir(&parent)?;
    publish::create_directory(&parent.join("bundle"), |staging| {
        fs::write(staging.join("page.json"), b"evidence")?;
        fs::rename(&parent, &moved)?;
        fs::create_dir(&parent)?;
        Ok(())
    })?;
    assert_eq!(fs::read(moved.join("bundle/page.json"))?, b"evidence");
    assert_eq!(fs::read_dir(parent)?.count(), 0);
    Ok(())
}
