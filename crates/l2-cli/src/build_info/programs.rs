//! Inspect installation metadata without launching any program
use std::{env, path::Path};

#[cfg(target_os = "linux")]
fn executable(path: &Path) -> bool {
    use rustix::fs::{Access, AtFlags, CWD, accessat};
    accessat(CWD, path, Access::EXEC_OK, AtFlags::EACCESS).is_ok()
}

#[cfg(not(target_os = "linux"))]
fn executable(path: &Path) -> bool {
    path.is_file()
}

pub(super) fn dependency(name: &str) -> &'static str {
    let Some(paths) = env::var_os("PATH") else {
        return "path_unset";
    };
    let mut status = "missing";
    // Bound filesystem lookups and distinguish an incomplete search from absence
    for (index, dir) in env::split_paths(&paths).enumerate() {
        if index == 64 {
            return "search_limit";
        }
        let path = dir.join(name);
        match path.metadata() {
            Ok(meta) if meta.is_file() && executable(&path) => return "available",
            Ok(_) => status = "not_executable",
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => status = "inaccessible",
        }
    }
    status
}

#[cfg(all(target_os = "linux", feature = "live"))]
pub(super) fn helper_status() -> &'static str {
    use l2_helper::process_security::pin_trusted_executable;
    use std::{fs, io};

    let Ok(exe) = env::current_exe() else {
        return "unknown";
    };
    let helper = exe.with_file_name("l2-capture-helper");
    match fs::symlink_metadata(&helper) {
        Ok(meta) if !meta.is_file() => return "invalid",
        Err(error) if error.kind() == io::ErrorKind::NotFound => return "missing",
        Err(_) => return "inaccessible",
        Ok(_) => {}
    }
    // Reuse the launcher's ownership and mode policy. This snapshot grants no authority
    match pin_trusted_executable(&helper) {
        Ok(_) if executable(&helper) => "present",
        Ok(_) => "not_executable",
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => "untrusted",
        Err(_) => "inaccessible",
    }
}

#[cfg(not(all(target_os = "linux", feature = "live")))]
pub(super) const fn helper_status() -> &'static str {
    "disabled"
}
