#[cfg(target_os = "linux")]
thread_local! {
    pub(super) static NEXT_SCANNED_ENTRY: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(target_os = "linux")]
pub(in crate::workbench::tshark) fn after_tree_entry() {
    if let Some(observer) = NEXT_SCANNED_ENTRY.take() {
        observer();
    }
}

#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
thread_local! {
    pub(super) static OBSERVED_POLLS: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    pub(super) static NEXT_POLL_ERROR: std::cell::Cell<Option<nix::errno::Errno>> = const { std::cell::Cell::new(None) };
    pub(super) static PERSISTENT_POLL_ERROR: std::cell::Cell<Option<nix::errno::Errno>> = const { std::cell::Cell::new(None) };
    pub(super) static FINAL_SCAN_OBSERVER: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
pub(in crate::workbench::tshark::process) fn before_final_scan() {
    if let Some(observer) = FINAL_SCAN_OBSERVER.take() {
        observer();
    }
}

#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
pub(in crate::workbench::tshark::process) fn record_observe() {
    OBSERVED_POLLS.with(|count| {
        count.set(count.get().map(|value| value + 1));
    });
}

#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
pub(in crate::workbench::tshark::process) fn waitid_with_fault(
    pid: nix::unistd::Pid,
    flags: nix::sys::wait::WaitPidFlag,
) -> nix::Result<nix::sys::wait::WaitStatus> {
    NEXT_POLL_ERROR
        .take()
        .or_else(|| PERSISTENT_POLL_ERROR.get())
        .map_or_else(
            || super::super::waitid(super::super::Id::Pid(pid), flags),
            Err,
        )
}
