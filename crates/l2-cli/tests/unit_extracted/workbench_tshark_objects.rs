use super::*;
use crate::workbench::tshark::budget::ObjectFileSnapshot;
use l2_workbench::{
    job::CgroupMemoryEvents,
    tshark::{ScopeReceipt, ScopeUsage},
};
use std::{fs, time::Duration};

#[test]
fn resource_limit_error_retains_partial_snapshot_and_notes_oom() -> Result<(), Box<dyn Error>> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("objects");
    let protocol = root.join("http");
    fs::create_dir_all(&protocol)?;
    let object = protocol.join("saved.bin");
    fs::write(&object, b"partial-ok")?;
    let stable = StableObject {
        relative_path: PathBuf::from("http/saved.bin"),
        snapshot: ObjectFileSnapshot::from_metadata(&fs::symlink_metadata(&object)?)
            .ok_or("snapshot missing")?,
    };
    let receipt = ScopeReceipt {
        memory_max_bytes: 4096,
        memory_high_bytes: 2048,
        swap_max_bytes: 0,
        tasks_max: 8,
        effective_memory_max_bytes: 4096,
        effective_memory_high_bytes: 2048,
        effective_swap_max_bytes: 0,
        effective_tasks_max: 8,
        usage: Some(ScopeUsage {
            memory_peak_bytes: Some(4096),
            tasks_peak: Some(1),
            memory_events: Some(CgroupMemoryEvents {
                oom: 1,
                oom_kill: 1,
                ..CgroupMemoryEvents::default()
            }),
            tasks_max_events: Some(0),
            observed_after_stop: true,
            observed_while_frozen: false,
        }),
    };
    let resolved = resolve_object_export(
        Err(process::ProcessError::ObjectExportResourceLimit(
            process::ObjectExportResourceLimit {
                limit: process::ResourceLimit::Memory,
                stderr: Vec::new(),
                stderr_truncated: false,
                stderr_complete: true,
                usage: ObjectExportUsage {
                    temporary_bytes_peak: 10,
                    temporary_files_peak: 1,
                    temporary_tree_entries_peak: 2,
                    protocol_directory_count: 1,
                    temporary_scan_complete: true,
                },
                stable_objects: vec![stable],
            },
        )),
        &root,
        &temp.path().join("partial"),
        &[(String::from("http"), protocol)],
        Instant::now() + Duration::from_secs(5),
        None,
        Some(&receipt),
    )?;
    assert_eq!(resolved.status, ObjectExportStatus::Partial);
    assert_eq!(resolved.directories.len(), 1);
    let (_, dir) = resolved.directories.first().ok_or("missing directory")?;
    assert_eq!(fs::read(dir.join("saved.bin"))?, b"partial-ok");
    assert!(
        resolved
            .issues
            .iter()
            .any(|issue| issue.contains("out-of-memory")),
        "issues: {:?}",
        resolved.issues
    );
    Ok(())
}
