use super::*;

pub(super) struct FailingSpawner;

impl WorkerSpawner for FailingSpawner {
    fn spawn<F>(&mut self, _name: &'static str, _worker: F) -> io::Result<JoinHandle<()>>
    where
        F: FnOnce() + Send + 'static,
    {
        Err(io::Error::new(io::ErrorKind::WouldBlock, "worker failed"))
    }
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub(super) enum VerifyMode {
    #[default]
    Accept,
    Reject,
    Pending,
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub(super) enum GateFault {
    #[default]
    None,
    Stop,
    StopOnce,
    Member,
    PendingFreeze,
    OtherMember,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum FreezeState {
    #[default]
    Idle,
    Requested,
    Frozen,
    Verified,
}

#[derive(Default)]
pub(super) struct TestGate {
    pub(super) verify_mode: VerifyMode,
    pub(super) verifications: usize,
    pub(super) child: Option<u32>,
    pub(super) stops: usize,
    pub(super) fault: GateFault,
    pub(super) stop_delay: Duration,
    pub(super) cancel_on_stop: Option<Job>,
    pub(super) waitable_on_stop: Option<bool>,
    pub(super) freeze: FreezeState,
    pub(super) cancel_on_freeze: Option<Job>,
}

impl ProcessGate for TestGate {
    fn verify(&mut self, child: u32) -> io::Result<bool> {
        self.verifications += 1;
        match self.verify_mode {
            VerifyMode::Accept => {
                self.child = Some(child);
                Ok(true)
            }
            VerifyMode::Pending => Ok(false),
            VerifyMode::Reject => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "wrong scope",
            )),
        }
    }

    fn stop(&mut self, _deadline: Instant) -> io::Result<()> {
        if self.verify_mode == VerifyMode::Pending {
            return Err(io::Error::other("unverified scope was stopped"));
        }
        self.stops += 1;
        if self.verify_mode == VerifyMode::Reject {
            return Ok(());
        }
        if let Some(job) = &self.cancel_on_stop {
            job.request_cancel();
        }
        std::thread::sleep(self.stop_delay);
        self.waitable_on_stop = self
            .child
            .map(|child| Path::new(&format!("/proc/{child}")).exists());
        if self.fault == GateFault::Stop || (self.fault == GateFault::StopOnce && self.stops == 1) {
            Err(io::Error::other("scope kill failed"))
        } else {
            Ok(())
        }
    }

    fn verify_member(&self, _process: &fs::File) -> io::Result<()> {
        match self.verify_mode {
            VerifyMode::Pending => Err(io::Error::other("unverified scope was queried")),
            VerifyMode::Accept if self.fault == GateFault::Member => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "wrong member",
            )),
            VerifyMode::Reject | VerifyMode::Accept => Ok(()),
        }
    }

    fn request_freeze(&mut self) -> io::Result<()> {
        if self.verify_mode != VerifyMode::Accept {
            return Err(io::Error::other("unverified freeze"));
        }
        self.freeze = FreezeState::Requested;
        Ok(())
    }

    fn poll_frozen(&mut self) -> io::Result<bool> {
        if self.verify_mode != VerifyMode::Accept {
            return Err(io::Error::other("unverified freeze"));
        }
        if let Some(job) = &self.cancel_on_freeze {
            job.request_cancel();
        }
        let frozen = self.freeze != FreezeState::Idle && self.fault != GateFault::PendingFreeze;
        if frozen {
            self.freeze = FreezeState::Frozen;
        }
        Ok(frozen)
    }

    fn verify_only_members(&mut self, outer_pid: u32) -> io::Result<()> {
        if self.verify_mode != VerifyMode::Accept {
            return Err(io::Error::other("unverified freeze"));
        }
        if self.freeze != FreezeState::Frozen
            || self.child != Some(outer_pid)
            || self.fault == GateFault::OtherMember
        {
            return Err(io::Error::other("unexpected scope member"));
        }
        self.freeze = FreezeState::Verified;
        Ok(())
    }
}

pub(super) fn run_gated(
    script: &str,
    environment: &[(OsString, OsString)],
    timeout: Duration,
    job: Option<&Job>,
    spawner: &mut impl WorkerSpawner,
    gate: &mut TestGate,
) -> Result<super::super::super::Output, ProcessError> {
    run_with_gate_and_spawner(
        Path::new("/bin/sh"),
        &sh_args(script),
        environment,
        capture_policy(timeout, job),
        spawner,
        gate,
    )
}

pub(super) fn run_streaming_gated(
    script: &str,
    environment: &[(OsString, OsString)],
    root: &Path,
    gate: &mut TestGate,
    storage: Option<&mut Option<crate::workbench::tshark::output_storage::OutputStorage>>,
) -> Result<super::super::super::StreamOutput, ProcessError> {
    run_streaming_inner(
        Path::new("/bin/sh"),
        &sh_args(script),
        environment,
        policy(
            Instant::now() + Duration::from_secs(2),
            root,
            0,
            ObjectExportBudget::default(),
        ),
        &mut ThreadSpawner,
        Some(gate),
        storage,
    )
}

pub(super) fn assert_proc_gone(pid: u32) {
    assert!(!Path::new(&format!("/proc/{pid}")).exists());
}

pub(super) const fn scope_receipt(usage: Option<ScopeUsage>) -> ScopeReceipt {
    ScopeReceipt {
        memory_max_bytes: 4096,
        memory_high_bytes: 2048,
        swap_max_bytes: 0,
        tasks_max: 4,
        effective_memory_max_bytes: 4096,
        effective_memory_high_bytes: 2048,
        effective_swap_max_bytes: 0,
        effective_tasks_max: 4,
        usage,
    }
}

pub(super) const fn scope_usage(
    memory_events: Option<CgroupMemoryEvents>,
    tasks_max_events: Option<u64>,
    observed_after_stop: bool,
) -> ScopeUsage {
    ScopeUsage {
        memory_peak_bytes: None,
        tasks_peak: None,
        memory_events,
        tasks_max_events,
        observed_after_stop,
        observed_while_frozen: false,
    }
}
