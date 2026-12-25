//! Bounded directory-pinned scanning of `TShark` exported object trees

use super::{
    budget::{
        ObjectExportBudget, ObjectExportLimit, ObjectExportResource, ObjectExportUsage,
        ObjectFileSnapshot, StableObject,
    },
    process::{ProcessError, StreamingPolicy, check_budget, read_other},
};
use std::{
    cmp::Ordering,
    fs::{self, File},
    io,
    path::{Path, PathBuf},
};

pub(super) const MAX_PINNED_DIRECTORIES: usize = 32;

#[cfg(test)]
pub(super) fn observe_object_tree(
    policy: StreamingPolicy<'_>,
    usage: &mut ObjectExportUsage,
) -> Result<ObjectTreeScan, ProcessError> {
    observe_object_tree_mode(policy, usage, true)
}

pub(super) fn observe_object_tree_mode(
    policy: StreamingPolicy<'_>,
    usage: &mut ObjectExportUsage,
    final_scan: bool,
) -> Result<ObjectTreeScan, ProcessError> {
    usage.temporary_scan_complete = false;
    check_budget(policy.deadline, policy.job)?;
    let root_directory = open_tree_directory(policy.object_root).map_err(ProcessError::Read)?;
    // Cap pinned directory descriptors so adversarial subdirs cannot exhaust parent FDs
    let mut directories: Vec<(PathBuf, Option<File>)> = vec![(
        PathBuf::new(),
        Some(root_directory.try_clone().map_err(ProcessError::Read)?),
    )];
    let maximum_entries = policy
        .object_budget
        .temporary_files
        .checked_add(policy.protocol_directory_count)
        .ok_or_else(|| read_other("TShark object entry budget overflow"))?;
    let mut scan = ObjectTreeScan::default();
    while let Some((relative_directory, pinned_directory)) = directories.pop() {
        check_budget(policy.deadline, policy.job)?;
        let directory = match pinned_directory {
            Some(directory) => directory,
            None => match open_relative_tree_directory(&root_directory, &relative_directory) {
                Ok(directory) => directory,
                Err(error) if !final_scan && is_transient_scan_error(&error) => {
                    scan.transient_change = true;
                    continue;
                }
                Err(error) => return Err(ProcessError::Read(error)),
            },
        };
        // Each descriptor pins its directory even if the child replaces its name
        let directory_path = tree_directory_source(&directory).map_err(ProcessError::Read)?;
        let entries = match fs::read_dir(directory_path) {
            Ok(entries) => entries,
            Err(error)
                if !final_scan
                    && !relative_directory.as_os_str().is_empty()
                    && is_transient_scan_error(&error) =>
            {
                scan.transient_change = true;
                continue;
            }
            Err(error) => return Err(ProcessError::Read(error)),
        };
        for entry in entries {
            check_budget(policy.deadline, policy.job)?;
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) if !final_scan && is_transient_scan_error(&error) => {
                    scan.transient_change = true;
                    continue;
                }
                Err(error) => return Err(ProcessError::Read(error)),
            };
            observe_tree_entry(
                &entry,
                &mut directories,
                &relative_directory,
                &mut scan,
                maximum_entries,
                policy.object_budget,
                usage,
                final_scan,
            )?;
            #[cfg(all(test, target_os = "linux"))]
            super::process::tests::after_tree_entry();
        }
    }
    check_budget(policy.deadline, policy.job)?;
    usage.temporary_bytes_peak = usage.temporary_bytes_peak.max(scan.bytes);
    usage.temporary_files_peak = usage.temporary_files_peak.max(scan.files);
    scan.stable_objects
        .sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
    check_budget(policy.deadline, policy.job)?;
    usage.temporary_scan_complete = !scan.transient_change;
    Ok(scan)
}

#[derive(Default)]
pub(super) struct ObjectTreeScan {
    pub(super) bytes: u64,
    pub(super) files: u64,
    pub(super) entries: u64,
    pub(super) transient_change: bool,
    pub(super) stable_objects: Vec<StableObject>,
}

fn is_transient_scan_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

fn bump_peak(
    counter: &mut u64,
    delta: u64,
    peak: &mut u64,
    overflow_msg: &'static str,
) -> Result<(), ProcessError> {
    *counter = counter
        .checked_add(delta)
        .ok_or_else(|| read_other(overflow_msg))?;
    *peak = (*peak).max(*counter);
    Ok(())
}

const fn check_limit(
    observed: u64,
    maximum: u64,
    resource: ObjectExportResource,
    usage: ObjectExportUsage,
) -> Result<(), ProcessError> {
    if observed > maximum {
        return Err(ProcessError::ObjectExportLimit(ObjectExportLimit::new(
            resource, maximum, observed, usage,
        )));
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "tree entry observation updates scan counters and directory queue in place"
)]
pub(super) fn observe_tree_entry(
    entry: &fs::DirEntry,
    directories: &mut Vec<(PathBuf, Option<File>)>,
    relative_directory: &Path,
    scan: &mut ObjectTreeScan,
    maximum_entries: u64,
    budget: ObjectExportBudget,
    usage: &mut ObjectExportUsage,
    final_scan: bool,
) -> Result<(), ProcessError> {
    let path = entry.path();
    let relative_path = relative_directory.join(entry.file_name());
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if !final_scan && is_transient_scan_error(&error) => {
            scan.transient_change = true;
            return Ok(());
        }
        Err(error) => return Err(ProcessError::Read(error)),
    };
    bump_peak(
        &mut scan.entries,
        1,
        &mut usage.temporary_tree_entries_peak,
        "TShark tree entry count overflow",
    )?;
    if metadata.file_type().is_dir() {
        check_limit(
            scan.entries,
            maximum_entries,
            ObjectExportResource::TreeEntries,
            *usage,
        )?;
        let pinned = if directories.len() < MAX_PINNED_DIRECTORIES {
            match open_tree_directory(&path) {
                Ok(directory) => Some(directory),
                Err(error) if !final_scan && is_transient_scan_error(&error) => {
                    scan.transient_change = true;
                    return Ok(());
                }
                Err(error) => return Err(ProcessError::Read(error)),
            }
        } else {
            None
        };
        directories.push((relative_path, pinned));
        return Ok(());
    }
    bump_peak(
        &mut scan.files,
        1,
        &mut usage.temporary_files_peak,
        "TShark object file count overflow",
    )?;
    check_limit(
        scan.files,
        budget.temporary_files,
        ObjectExportResource::Files,
        *usage,
    )?;
    if metadata.file_type().is_file() {
        bump_peak(
            &mut scan.bytes,
            metadata.len(),
            &mut usage.temporary_bytes_peak,
            "TShark object byte count overflow",
        )?;
        check_limit(
            scan.bytes,
            budget.temporary_bytes,
            ObjectExportResource::Bytes,
            *usage,
        )?;
    }
    check_limit(
        scan.entries,
        maximum_entries,
        ObjectExportResource::TreeEntries,
        *usage,
    )?;
    if let Some(relative_path) = eligible_object_path(&relative_path)
        && let Some(snapshot) = ObjectFileSnapshot::from_metadata(&metadata)
    {
        scan.stable_objects.push(StableObject {
            relative_path,
            snapshot,
        });
    }
    Ok(())
}

fn eligible_object_path(relative_path: &Path) -> Option<std::path::PathBuf> {
    use std::path::Component;

    let mut components = relative_path.components();
    matches!(
        (components.next(), components.next(), components.next()),
        (Some(Component::Normal(_)), Some(Component::Normal(_)), None)
    )
    .then(|| relative_path.to_owned())
}

#[cfg(target_os = "linux")]
pub(super) fn open_tree_directory(path: &Path) -> io::Result<File> {
    use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt};

    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

#[cfg(target_os = "linux")]
fn open_relative_tree_directory(root: &File, relative: &Path) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags, openat};
    use std::path::Component;

    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut current = root.try_clone()?;
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid relative object directory path",
            ));
        };
        current = File::from(openat(&current, name, flags, Mode::empty())?);
    }
    Ok(current)
}

#[cfg(not(target_os = "linux"))]
fn unsupported_scan() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "safe TShark object scanning requires Linux",
    )
}

#[cfg(not(target_os = "linux"))]
pub(super) fn open_tree_directory(_path: &Path) -> io::Result<File> {
    Err(unsupported_scan())
}

#[cfg(not(target_os = "linux"))]
fn open_relative_tree_directory(_root: &File, _relative: &Path) -> io::Result<File> {
    Err(unsupported_scan())
}

#[cfg(target_os = "linux")]
fn tree_directory_source(directory: &File) -> io::Result<std::path::PathBuf> {
    super::secure_files::descriptor_source(directory)
}

#[cfg(not(target_os = "linux"))]
fn tree_directory_source(_directory: &File) -> io::Result<std::path::PathBuf> {
    Err(unsupported_scan())
}

pub(super) fn intersect_object_scans(
    previous: &[StableObject],
    current: &[StableObject],
) -> Vec<StableObject> {
    let mut stable = Vec::new();
    let (mut previous_index, mut current_index) = (0, 0);
    while let (Some(before), Some(now)) = (previous.get(previous_index), current.get(current_index))
    {
        match before.relative_path.cmp(&now.relative_path) {
            Ordering::Less => previous_index += 1,
            Ordering::Greater => current_index += 1,
            Ordering::Equal => {
                if before.snapshot == now.snapshot {
                    stable.push(now.clone());
                }
                previous_index += 1;
                current_index += 1;
            }
        }
    }
    stable
}
