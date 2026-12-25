use super::*;
use l2_workbench::{
    job::CgroupMemoryEvents,
    tshark::{ScopeReceipt, ScopeUsage},
};

#[test]
fn observe_object_tree_bounds_open_fds_with_many_subdirectories() -> Result<(), Box<dyn Error>> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("objects");
    let protocol = root.join("http");
    fs::create_dir_all(&protocol)?;
    // Create far more directories than MAX_PINNED_DIRECTORIES to verify no EMFILE
    for index in 0..128 {
        fs::create_dir(protocol.join(format!("dir-{index}")))?;
    }
    let mut usage = ObjectExportUsage::default();
    let scan = observe_object_tree_mode(
        StreamingPolicy {
            stderr_maximum: 64,
            deadline: Instant::now() + Duration::from_secs(5),
            object_root: &root,
            protocol_directory_count: 1,
            object_budget: ObjectExportBudget {
                temporary_bytes: 1024 * 1024,
                temporary_files: 512,
            },
            job: None,
        },
        &mut usage,
        true,
    )?;
    assert_eq!(scan.entries, 129);
    assert!(usage.temporary_scan_complete);
    Ok(())
}

#[test]
fn live_scan_tolerates_transient_entry_removal() -> Result<(), Box<dyn Error>> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("objects");
    let protocol = root.join("http");
    fs::create_dir_all(&protocol)?;
    let vanished = protocol.join("vanished.bin");
    fs::write(&vanished, b"transient")?;
    let entry = fs::read_dir(&protocol)?
        .next()
        .ok_or("missing directory entry")??;
    // Remove the file after read_dir yielded it, simulating a concurrent writer rename/unlink
    fs::remove_file(&vanished)?;
    let mut directories = Vec::new();
    let mut scan = ObjectTreeScan::default();
    let mut usage = ObjectExportUsage::default();
    observe_tree_entry(
        &entry,
        &mut directories,
        Path::new("http"),
        &mut scan,
        16,
        ObjectExportBudget::default(),
        &mut usage,
        false,
    )?;
    assert!(scan.transient_change);
    assert_eq!(scan.files, 0);
    // Final post-stop scans must still report missing entries as read errors
    let final_result = observe_tree_entry(
        &entry,
        &mut directories,
        Path::new("http"),
        &mut scan,
        16,
        ObjectExportBudget::default(),
        &mut usage,
        true,
    );
    assert!(matches!(final_result, Err(ProcessError::Read(_))));
    Ok(())
}

struct OomGate {
    receipt: ScopeReceipt,
}

impl ProcessGate for OomGate {
    fn verify(&mut self, _child: u32) -> io::Result<bool> {
        Ok(true)
    }
    fn stop(&mut self, _deadline: Instant) -> io::Result<()> {
        self.receipt.usage = Some(ScopeUsage {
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
        });
        Ok(())
    }
    fn receipt(&self) -> Option<ScopeReceipt> {
        Some(self.receipt)
    }
    fn verify_member(&self, _process: &File) -> io::Result<()> {
        Ok(())
    }
    fn request_freeze(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn poll_frozen(&mut self) -> io::Result<bool> {
        Ok(true)
    }
    fn verify_only_members(&mut self, _outer_pid: u32) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn streaming_oom_kill_converts_containment_eof_to_resource_limit() -> Result<(), Box<dyn Error>> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("objects");
    let protocol = root.join("http");
    fs::create_dir_all(&protocol)?;
    let file = protocol.join("partial.bin");
    fs::write(&file, b"ok")?;
    let scan_policy = StreamingPolicy {
        stderr_maximum: 64,
        deadline: Instant::now() + Duration::from_secs(5),
        object_root: &root,
        protocol_directory_count: 1,
        object_budget: ObjectExportBudget::default(),
        job: None,
    };
    let mut monitor = StreamingMonitor::new(scan_policy, Arc::default());
    // Run two scans so partial.bin is verified stable before OOM
    monitor.scan_objects_mode(scan_policy, false)?;
    monitor.scan_objects_mode(scan_policy, false)?;
    assert_eq!(monitor.stable_objects.len(), 1);

    let mut gate = OomGate {
        receipt: ScopeReceipt {
            memory_max_bytes: 4096,
            memory_high_bytes: 2048,
            swap_max_bytes: 0,
            tasks_max: 8,
            effective_memory_max_bytes: 4096,
            effective_memory_high_bytes: 2048,
            effective_swap_max_bytes: 0,
            effective_tasks_max: 8,
            usage: None,
        },
    };
    let mut scope = ScopeSession::new(Some(&mut gate));
    scope.verified = true;
    scope.stop()?;
    let mapped = map_streaming_error(
        &scope,
        &monitor,
        invalid_control("sandbox control ended before completion"),
    );
    let ProcessError::ObjectExportResourceLimit(stopped) = mapped else {
        return Err(format!("expected ObjectExportResourceLimit, got {mapped:?}").into());
    };
    assert_eq!(stopped.limit, ResourceLimit::Memory);
    assert_eq!(stopped.stable_objects.len(), 1);
    Ok(())
}
