#[cfg(target_os = "linux")]
use super::open_tree_directory;
use super::{
    ObjectExportResource, ProcessError, StreamOutput, StreamingMonitor, StreamingPolicy,
    run_streaming,
};
use crate::workbench::tshark::ObjectExportBudget;
use l2_workbench::job::Job;
#[cfg(target_os = "linux")]
use std::fs;
use std::{
    error::Error,
    ffi::OsString,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[cfg(target_os = "linux")]
use hooks::NEXT_SCANNED_ENTRY;
#[cfg(target_os = "linux")]
pub(in crate::workbench::tshark) use hooks::after_tree_entry;
#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
use hooks::{FINAL_SCAN_OBSERVER, NEXT_POLL_ERROR, OBSERVED_POLLS, PERSISTENT_POLL_ERROR};
#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
pub(super) use hooks::{before_final_scan, record_observe, waitid_with_fault};
#[cfg(target_os = "linux")]
use support::{assert_pid_stopped, capture_policy, process_is_running, wait_until};
use support::{
    empty_object_root, env_path, policy, run_sh_streaming, sh_args, temp_objects,
    temp_protocol_objects,
};

#[path = "process/capture.rs"]
mod capture;

#[cfg(target_os = "linux")]
#[path = "process/spawn_failure.rs"]
mod spawn_failure;

#[cfg(target_os = "linux")]
#[path = "process/containment.rs"]
mod containment;

#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
#[path = "process/pgid_reuse.rs"]
mod pgid_reuse;

#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
#[path = "process/group_cleanup.rs"]
mod group_cleanup;

#[cfg(target_os = "linux")]
#[path = "process/scan_race.rs"]
mod scan_race;

#[path = "process/hooks.rs"]
mod hooks;
#[path = "process/object_scan.rs"]
mod object_scan;
#[path = "process/streaming.rs"]
mod streaming;
#[path = "process/support.rs"]
mod support;
