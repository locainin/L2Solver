use super::snapshot::{HashControl, hash_file};
use std::{
    fs::{self, File},
    io,
    path::{Path, PathBuf},
};

pub(super) fn resolve_executable(program: &Path) -> io::Result<PathBuf> {
    let has_path_component = program.is_absolute()
        || program.components().count() > 1
        || program
            .parent()
            .is_some_and(|parent| !parent.as_os_str().is_empty());
    if has_path_component {
        return executable_file(program, false)?.ok_or_else(|| executable_not_found(program));
    }
    let search_path = std::env::var_os("PATH").unwrap_or_default();
    resolve_executable_in_search_path(program, &search_path)
}

pub(super) fn resolve_executable_in_search_path(
    program: &Path,
    search_path: &std::ffi::OsStr,
) -> io::Result<PathBuf> {
    for directory in std::env::split_paths(search_path) {
        // Never resolve empty PATH segments against the current working directory
        if directory.as_os_str().is_empty() {
            continue;
        }
        let candidate = directory.join(program);
        if let Some(resolved) = executable_file(&candidate, true)? {
            return Ok(resolved);
        }
        #[cfg(windows)]
        if candidate.extension().is_none()
            && let Some(resolved) = executable_file(&candidate.with_extension("exe"), true)?
        {
            return Ok(resolved);
        }
    }
    Err(executable_not_found(program))
}

fn executable_file(path: &Path, skip_search_errors: bool) -> io::Result<Option<PathBuf>> {
    let resolved = match path.canonicalize() {
        Ok(path) => path,
        Err(error) if is_skippable_lookup_error(&error, skip_search_errors) => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = match fs::metadata(&resolved) {
        Ok(metadata) => metadata,
        Err(error) if is_skippable_lookup_error(&error, skip_search_errors) => return Ok(None),
        Err(error) => return Err(error),
    };
    if !metadata.is_file() {
        return Ok(None);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        if metadata.permissions().mode() & 0o111 == 0 {
            return Ok(None);
        }
        // Skip files that are executable only by another user or group
        if rustix::fs::accessat(
            rustix::fs::CWD,
            &resolved,
            rustix::fs::Access::EXEC_OK,
            rustix::fs::AtFlags::EACCESS,
        )
        .is_err()
        {
            return Ok(None);
        }
    }
    Ok(Some(resolved))
}

fn is_skippable_lookup_error(error: &io::Error, skip_search_errors: bool) -> bool {
    if error.kind() == io::ErrorKind::NotFound {
        return true;
    }
    skip_search_errors
        && matches!(
            error.kind(),
            io::ErrorKind::PermissionDenied | io::ErrorKind::NotADirectory
        )
}

fn executable_not_found(program: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        format!("TShark executable not found: {}", program.display()),
    )
}

pub(super) fn verify_executable_unchanged(
    file: &mut File,
    length: u64,
    digest: &str,
    control: HashControl<'_>,
) -> io::Result<()> {
    let (current_length, current_digest) = hash_file(file, length, control)?;
    if current_length != length || current_digest != digest {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TShark executable changed while enrichment was running",
        ));
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod regression_tests {
    use super::*;
    use std::{ffi::OsString, os::unix::fs::PermissionsExt};

    #[test]
    fn search_path_skips_empty_nondir_and_unreadable_entries() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let not_a_dir = temp.path().join("regular-file");
        fs::write(&not_a_dir, b"not a directory")?;

        let unreadable = temp.path().join("unreadable");
        fs::create_dir(&unreadable)?;
        fs::write(unreadable.join("tshark"), b"hidden")?;
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000))?;

        let valid_dir = temp.path().join("bin");
        fs::create_dir(&valid_dir)?;
        let selected = valid_dir.join("tshark");
        fs::write(&selected, b"#!/bin/sh\n")?;
        fs::set_permissions(&selected, fs::Permissions::from_mode(0o755))?;

        // Leading colon creates an empty PATH segment that must not search CWD
        let mut search_path = OsString::from(":");
        search_path.push(not_a_dir.as_os_str());
        search_path.push(":");
        search_path.push(unreadable.as_os_str());
        search_path.push(":");
        search_path.push(valid_dir.as_os_str());

        let result = resolve_executable_in_search_path(Path::new("tshark"), &search_path);
        // Restore permissions so tempdir cleanup succeeds
        let _ = fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o700));
        assert_eq!(result?, selected.canonicalize()?);
        Ok(())
    }

    #[test]
    fn search_path_ignores_empty_segment_when_cwd_has_program() -> io::Result<()> {
        let empty = OsString::from("::");
        let error = resolve_executable_in_search_path(Path::new("Cargo.toml"), &empty)
            .err()
            .ok_or_else(|| io::Error::other("empty PATH segment resolved a file"))?;
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        Ok(())
    }
}
