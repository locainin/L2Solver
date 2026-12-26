//! Copy unchanged private exported objects into a verified snapshot tree

use super::super::budget::StableObject;
use super::valid_type;
use l2_workbench::job::Job;
use std::{
    collections::BTreeMap,
    error::Error,
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    time::Instant,
};

pub(super) struct PartialObjectSnapshot {
    pub(super) directories: Vec<(String, PathBuf)>,
    pub(super) omitted_unstable: bool,
    pub(super) deadline_reached: bool,
}

/// Copy only unchanged, private regular objects from the stopped process snapshot
pub(super) fn retain_stable_objects(
    object_root: &Path,
    snapshot_root: &Path,
    stable_objects: &[StableObject],
    allowed_directories: &[(String, PathBuf)],
    deadline: Instant,
    job: Option<&Job>,
) -> Result<PartialObjectSnapshot, Box<dyn Error>> {
    if let Some(job) = job {
        job.check_cancelled()?;
    }
    if stable_objects.is_empty() {
        return Ok(PartialObjectSnapshot {
            directories: Vec::new(),
            omitted_unstable: false,
            deadline_reached: false,
        });
    }
    if Instant::now() >= deadline {
        return Ok(PartialObjectSnapshot {
            directories: Vec::new(),
            omitted_unstable: false,
            deadline_reached: true,
        });
    }
    if !safe_directory(object_root) {
        return Ok(PartialObjectSnapshot {
            directories: Vec::new(),
            omitted_unstable: true,
            deadline_reached: false,
        });
    }
    fs::create_dir(snapshot_root)?;
    let mut directories = BTreeMap::<String, PathBuf>::new();
    let mut buffer = crate::input::io_buffer()?;
    let mut omitted_unstable = false;
    let mut deadline_reached = false;
    for object in stable_objects {
        match copy_stable_object(
            object_root,
            snapshot_root,
            object,
            allowed_directories,
            &mut directories,
            &mut buffer,
            deadline,
            job,
        )? {
            CopyOutcome::Copied => {}
            CopyOutcome::Changed => omitted_unstable = true,
            CopyOutcome::Deadline => {
                deadline_reached = true;
                break;
            }
        }
    }
    Ok(PartialObjectSnapshot {
        directories: directories.into_iter().collect(),
        omitted_unstable,
        deadline_reached,
    })
}

pub(super) enum CopyOutcome {
    Copied,
    Changed,
    Deadline,
}

#[expect(
    clippy::too_many_arguments,
    reason = "copying a verified object reuses a shared buffer and tracks directories and deadlines"
)]
fn copy_stable_object(
    object_root: &Path,
    snapshot_root: &Path,
    object: &StableObject,
    allowed_directories: &[(String, PathBuf)],
    directories: &mut BTreeMap<String, PathBuf>,
    buffer: &mut [u8],
    deadline: Instant,
    job: Option<&Job>,
) -> Result<CopyOutcome, Box<dyn Error>> {
    if !copy_has_time(deadline, job)? {
        return Ok(CopyOutcome::Deadline);
    }
    let Some((protocol, filename)) = stable_object_path(&object.relative_path) else {
        return Ok(CopyOutcome::Changed);
    };
    let source_directory = object_root.join(&protocol);
    if !allowed_directories
        .iter()
        .any(|(allowed_protocol, path)| allowed_protocol == &protocol && path == &source_directory)
    {
        return Ok(CopyOutcome::Changed);
    }
    if !safe_directory(&source_directory) {
        return Ok(CopyOutcome::Changed);
    }
    let source_path = source_directory.join(&filename);
    let Ok(source_link_metadata) = fs::symlink_metadata(&source_path) else {
        return Ok(CopyOutcome::Changed);
    };
    if !object.snapshot.matches(&source_link_metadata) {
        return Ok(CopyOutcome::Changed);
    }
    let Ok(mut source) = open_stable_object(&source_path) else {
        return Ok(CopyOutcome::Changed);
    };
    let Ok(source_metadata) = source.metadata() else {
        return Ok(CopyOutcome::Changed);
    };
    if !object.snapshot.matches(&source_metadata) {
        return Ok(CopyOutcome::Changed);
    }

    let (destination_directory, new_directory) = if let Some(directory) = directories.get(&protocol)
    {
        (directory.clone(), false)
    } else {
        let directory = snapshot_root.join(&protocol);
        fs::create_dir(&directory)?;
        (directory, true)
    };
    let destination_path = destination_directory.join(&filename);
    let mut destination_options = OpenOptions::new();
    destination_options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        destination_options.mode(0o600);
    }
    let mut destination = destination_options.open(&destination_path)?;
    // Never read beyond the length verified by the completed tree scan
    let copied = copy_object_data_with_buffer(
        &mut source,
        &mut destination,
        source_metadata.len(),
        buffer,
        deadline,
        job,
    );
    drop(destination);
    let source_matches = source
        .metadata()
        .is_ok_and(|metadata| object.snapshot.matches(&metadata))
        && fs::symlink_metadata(&source_path)
            .is_ok_and(|metadata| object.snapshot.matches(&metadata));
    if !matches!(copied, Ok(CopyOutcome::Copied)) || !source_matches {
        let _ = fs::remove_file(&destination_path);
        if new_directory {
            let _ = fs::remove_dir(&destination_directory);
        }
        return match copied {
            Ok(CopyOutcome::Copied) => Ok(CopyOutcome::Changed),
            other => other,
        };
    }
    directories.insert(protocol, destination_directory);
    Ok(CopyOutcome::Copied)
}

fn copy_has_time(deadline: Instant, job: Option<&Job>) -> Result<bool, Box<dyn Error>> {
    if let Some(job) = job {
        job.check_cancelled()?;
    }
    Ok(Instant::now() < deadline)
}

#[cfg(test)]
pub(super) fn copy_object_data(
    source: &mut File,
    destination: &mut File,
    remaining: u64,
    deadline: Instant,
    job: Option<&Job>,
) -> Result<CopyOutcome, Box<dyn Error>> {
    let mut buffer = crate::input::io_buffer()?;
    copy_object_data_with_buffer(source, destination, remaining, &mut buffer, deadline, job)
}

fn copy_object_data_with_buffer(
    source: &mut File,
    destination: &mut File,
    mut remaining: u64,
    buffer: &mut [u8],
    deadline: Instant,
    job: Option<&Job>,
) -> Result<CopyOutcome, Box<dyn Error>> {
    if !copy_has_time(deadline, job)? {
        return Ok(CopyOutcome::Deadline);
    }
    while remaining != 0 {
        if !copy_has_time(deadline, job)? {
            return Ok(CopyOutcome::Deadline);
        }
        let count = usize::try_from(remaining.min(u64::try_from(buffer.len())?))?;
        let target = buffer
            .get_mut(..count)
            .ok_or("invalid object copy buffer")?;
        let read = match source.read(target) {
            Ok(0) => return Ok(CopyOutcome::Changed),
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        };
        let mut bytes = buffer.get(..read).ok_or("invalid object copy length")?;
        while !bytes.is_empty() {
            if !copy_has_time(deadline, job)? {
                return Ok(CopyOutcome::Deadline);
            }
            let written = match destination.write(bytes) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero).into()),
                Ok(count) => count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            };
            bytes = bytes.get(written..).ok_or("invalid object write length")?;
        }
        remaining -= u64::try_from(read)?;
    }
    Ok(CopyOutcome::Copied)
}

fn stable_object_path(path: &Path) -> Option<(String, OsString)> {
    let mut components = path.components();
    let Component::Normal(protocol) = components.next()? else {
        return None;
    };
    let protocol = protocol.to_str()?;
    if !valid_type(protocol) {
        return None;
    }
    let Component::Normal(filename) = components.next()? else {
        return None;
    };
    if components.next().is_some() {
        return None;
    }
    Some((protocol.to_owned(), filename.to_owned()))
}

pub(super) fn safe_directory(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_dir())
}

fn open_stable_object(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    options.open(path)
}
