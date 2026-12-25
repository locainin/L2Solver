//! Process output types, error model, scope gate, and diagnostic tail buffer

use super::super::budget::{
    ObjectExportBudget, ObjectExportLimit, ObjectExportUsage, StableObject,
};
use super::POLL_SLEEP;
use super::group::observe_exit;
use l2_workbench::job::Job;
use std::{
    collections::VecDeque,
    error::Error,
    fmt,
    io::{self, Write},
    path::Path,
    process::{Child, ExitStatus},
    sync::{Arc, Mutex},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

#[cfg(target_os = "linux")]
use std::fs::File;

/// Captured output and final child status
pub(in crate::workbench::tshark) struct Output {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub status: ExitStatus,
    pub scope: Option<l2_workbench::tshark::ScopeReceipt>,
}

/// Exit status and a bounded tail of `TShark` diagnostics
pub(in crate::workbench::tshark) struct StreamOutput {
    pub stderr: Vec<u8>,
    pub stderr_truncated: bool,
    pub status: ExitStatus,
    pub object_usage: ObjectExportUsage,
    // A successful export uses the final scan after writers stop
    pub objects: Vec<StableObject>,
    pub unsafe_entries: bool,
    pub scope: Option<l2_workbench::tshark::ScopeReceipt>,
}

/// Timeout receipt with the last bounded diagnostic tail and observed object state
#[derive(Debug)]
pub(in crate::workbench::tshark) struct ObjectExportTimeout {
    pub stderr: Vec<u8>,
    pub stderr_truncated: bool,
    pub stderr_complete: bool,
    pub status: Option<ExitStatus>,
    pub usage: ObjectExportUsage,
    pub stable_objects: Vec<StableObject>,
}

impl ObjectExportTimeout {
    pub(in crate::workbench::tshark) fn describe(&self) -> String {
        let mut issue = String::from("TShark object export exceeded its time budget");
        if let Some(status) = self.status {
            use fmt::Write as _;
            let _ = write!(issue, " after child exit status {status}");
        }
        append_diagnostic_summary(
            &mut issue,
            &self.stderr,
            self.stderr_truncated,
            self.stderr_complete,
            "at timeout",
        );
        issue
    }
}

#[derive(Debug)]
pub(in crate::workbench::tshark) struct ObjectExportResourceLimit {
    pub limit: ResourceLimit,
    pub stderr: Vec<u8>,
    pub stderr_truncated: bool,
    pub stderr_complete: bool,
    pub usage: ObjectExportUsage,
    pub stable_objects: Vec<StableObject>,
}

impl ObjectExportResourceLimit {
    pub(in crate::workbench::tshark) fn describe(&self) -> String {
        let mut issue = String::from(match self.limit {
            ResourceLimit::Memory => {
                "TShark object export reached an out-of-memory condition in its resource scope"
            }
            ResourceLimit::Tasks => {
                "TShark object export reached the task limit in its resource scope"
            }
        });
        append_diagnostic_summary(
            &mut issue,
            &self.stderr,
            self.stderr_truncated,
            self.stderr_complete,
            "at resource limit",
        );
        issue
    }

    pub(in crate::workbench::tshark) fn diagnostic_issue(&self) -> Option<String> {
        let diagnostic = String::from_utf8_lossy(&self.stderr);
        if diagnostic.trim().is_empty() && !self.stderr_truncated {
            return None;
        }
        let mut issue = String::from("TShark object export diagnostics before resource limit");
        append_diagnostic_summary(
            &mut issue,
            &self.stderr,
            self.stderr_truncated,
            self.stderr_complete,
            "at resource limit",
        );
        Some(issue)
    }
}

fn append_diagnostic_summary(
    issue: &mut String,
    stderr: &[u8],
    truncated: bool,
    complete: bool,
    incomplete_context: &str,
) {
    let diagnostic = String::from_utf8_lossy(stderr);
    if !diagnostic.trim().is_empty() {
        issue.push_str(": ");
        issue.push_str(diagnostic.trim());
    }
    if truncated {
        issue.push_str(" [diagnostic output truncated]");
    } else if !complete {
        use fmt::Write as _;
        let _ = write!(
            issue,
            " [diagnostic output incomplete {incomplete_context}]"
        );
    }
}

#[derive(Default)]
pub(super) struct DiagnosticState {
    pub(super) stderr: VecDeque<u8>,
    pub(super) truncated: bool,
    pub(super) complete: bool,
    pub(super) error: Option<String>,
}

pub(super) type SharedDiagnostics = Arc<Mutex<DiagnosticState>>;

/// Constraints for one object-export streaming process
#[derive(Clone, Copy)]
pub(in crate::workbench::tshark) struct StreamingPolicy<'a> {
    pub stderr_maximum: usize,
    pub deadline: Instant,
    pub object_root: &'a Path,
    pub protocol_directory_count: u64,
    pub object_budget: ObjectExportBudget,
    pub job: Option<&'a Job>,
}

#[derive(Clone, Copy)]
pub(super) struct CapturePolicy<'a> {
    pub(super) timeout: Duration,
    pub(super) stdout_maximum: usize,
    pub(super) stderr_maximum: usize,
    pub(super) job: Option<&'a Job>,
}

pub(super) trait WorkerSpawner {
    fn spawn<F>(&mut self, name: &'static str, worker: F) -> io::Result<JoinHandle<()>>
    where
        F: FnOnce() + Send + 'static;
}

pub(super) struct ThreadSpawner;

impl WorkerSpawner for ThreadSpawner {
    fn spawn<F>(&mut self, name: &'static str, worker: F) -> io::Result<JoinHandle<()>>
    where
        F: FnOnce() + Send + 'static,
    {
        thread::Builder::new()
            .name(format!("tshark-{name}"))
            .spawn(worker)
    }
}

pub(super) fn start_worker(
    spawner: &mut impl WorkerSpawner,
    name: &'static str,
    worker: impl FnOnce() + Send + 'static,
) -> Result<JoinHandle<()>, ProcessError> {
    spawner
        .spawn(name, worker)
        .map_err(|source| ProcessError::WorkerSpawn {
            worker: name,
            source,
        })
}

pub(super) trait ProcessGate {
    fn verify(&mut self, child: u32) -> io::Result<bool>;
    fn stop(&mut self, deadline: Instant) -> io::Result<()>;
    fn sample_usage(&mut self) {}
    fn receipt(&self) -> Option<l2_workbench::tshark::ScopeReceipt> {
        None
    }
    #[cfg(target_os = "linux")]
    fn verify_member(&self, process: &File) -> io::Result<()>;
    #[cfg(target_os = "linux")]
    fn request_freeze(&mut self) -> io::Result<()>;
    #[cfg(target_os = "linux")]
    fn poll_frozen(&mut self) -> io::Result<bool>;
    #[cfg(target_os = "linux")]
    fn verify_only_members(&mut self, outer_pid: u32) -> io::Result<()>;
}

#[cfg(target_os = "linux")]
impl ProcessGate for super::super::resource_scope::Gate {
    fn verify(&mut self, child: u32) -> io::Result<bool> {
        self.verify(child)
    }
    fn stop(&mut self, deadline: Instant) -> io::Result<()> {
        self.stop_verified_scope(deadline)
    }
    fn sample_usage(&mut self) {
        self.sample_usage();
    }
    fn receipt(&self) -> Option<l2_workbench::tshark::ScopeReceipt> {
        self.receipt()
    }
    fn verify_member(&self, process: &File) -> io::Result<()> {
        self.verify_member(process)
    }
    fn request_freeze(&mut self) -> io::Result<()> {
        self.request_freeze()
    }
    fn poll_frozen(&mut self) -> io::Result<bool> {
        self.poll_frozen()
    }
    fn verify_only_members(&mut self, outer_pid: u32) -> io::Result<()> {
        self.verify_only_members(outer_pid)
    }
}

pub(super) struct ScopeSession<'a> {
    pub(super) gate: Option<&'a mut dyn ProcessGate>,
    pub(super) verified: bool,
    stopped: bool,
}

impl<'a> ScopeSession<'a> {
    pub(super) fn new(gate: Option<&'a mut dyn ProcessGate>) -> Self {
        Self {
            gate,
            verified: false,
            stopped: false,
        }
    }

    pub(super) fn enter(
        &mut self,
        child: &mut Child,
        deadline: Instant,
        job: Option<&Job>,
        keep_input: bool,
    ) -> Result<(), ProcessError> {
        let Some(gate) = self.gate.as_deref_mut() else {
            return Ok(());
        };
        poll_until(deadline, job, || {
            if observe_exit(child).map_err(ProcessError::Read)?.is_some() {
                return Err(containment_other(
                    "resource launcher exited before verification",
                ));
            }
            gate.verify(child.id()).map_err(ProcessError::Containment)
        })?;
        self.verified = true;
        check_budget(deadline, job)?;
        child
            .stdin
            .as_mut()
            .ok_or_else(|| containment_other("resource gate input unavailable"))?
            .write_all(b"scope\n")
            .map_err(ProcessError::Containment)?;
        if !keep_input {
            drop(child.stdin.take());
        }
        Ok(())
    }

    pub(super) fn sample_usage(&mut self) {
        if self.verified
            && !self.stopped
            && let Some(gate) = self.gate.as_deref_mut()
        {
            gate.sample_usage();
        }
    }

    pub(super) fn receipt(&self) -> Option<l2_workbench::tshark::ScopeReceipt> {
        if !self.verified {
            return None;
        }
        self.gate.as_deref().and_then(ProcessGate::receipt)
    }

    pub(super) fn stop(&mut self) -> Result<(), io::Error> {
        if !self.verified || self.stopped {
            return Ok(());
        }
        if let Some(gate) = self.gate.as_deref_mut() {
            gate.stop(Instant::now() + Duration::from_millis(500))?;
        }
        self.stopped = true;
        Ok(())
    }

    pub(super) fn failure(&mut self, primary: ProcessError) -> ProcessError {
        with_cleanup_error(primary, self.stop())
    }

    pub(super) fn stop_before_reap(&mut self) -> Result<(), ProcessError> {
        self.stop().map_err(|source| ProcessError::ScopeCleanup {
            primary: None,
            source,
        })
    }

    #[cfg(target_os = "linux")]
    pub(super) fn verify_member(&self, process: &File) -> Result<(), ProcessError> {
        if !self.verified {
            return Err(containment_other("resource scope is not verified"));
        }
        self.gate
            .as_deref()
            .ok_or_else(|| containment_other("resource scope unavailable"))?
            .verify_member(process)
            .map_err(ProcessError::Containment)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn finish_output(
        &mut self,
        outer_pid: u32,
        deadline: Instant,
        job: Option<&Job>,
    ) -> Result<(), ProcessError> {
        if !self.verified {
            return Err(containment_other("resource scope is not verified"));
        }
        let gate = self
            .gate
            .as_deref_mut()
            .ok_or_else(|| containment_other("resource scope unavailable"))?;
        check_budget(deadline, job)?;
        gate.request_freeze().map_err(ProcessError::Containment)?;
        poll_until(deadline, job, || {
            gate.poll_frozen().map_err(ProcessError::Containment)
        })?;
        check_budget(deadline, job)?;
        gate.verify_only_members(outer_pid)
            .map_err(ProcessError::Containment)?;
        check_budget(deadline, job)?;
        self.stop_before_reap()
    }
}

fn poll_until(
    deadline: Instant,
    job: Option<&Job>,
    mut ready: impl FnMut() -> Result<bool, ProcessError>,
) -> Result<(), ProcessError> {
    loop {
        check_budget(deadline, job)?;
        if ready()? {
            return Ok(());
        }
        thread::sleep(POLL_SLEEP);
    }
}

pub(in crate::workbench::tshark) fn check_budget(
    deadline: Instant,
    job: Option<&Job>,
) -> Result<(), ProcessError> {
    if job.is_some_and(Job::is_cancelled) {
        return Err(ProcessError::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(ProcessError::TimedOut);
    }
    Ok(())
}

pub(super) fn containment_other(message: &'static str) -> ProcessError {
    ProcessError::Containment(io::Error::other(message))
}

pub(in crate::workbench::tshark) fn read_other(message: &'static str) -> ProcessError {
    ProcessError::Read(io::Error::other(message))
}

#[cfg(target_os = "linux")]
pub(super) fn invalid_control(message: &'static str) -> ProcessError {
    ProcessError::Containment(io::Error::new(io::ErrorKind::InvalidData, message))
}

#[cfg(not(target_os = "linux"))]
pub(super) fn unsupported_scope() -> ProcessError {
    ProcessError::Containment(io::Error::new(
        io::ErrorKind::Unsupported,
        "resource scope unavailable",
    ))
}

pub(super) fn with_cleanup_error(primary: ProcessError, cleanup: io::Result<()>) -> ProcessError {
    match cleanup {
        Ok(()) => primary,
        Err(source) => ProcessError::ScopeCleanup {
            primary: Some(Box::new(primary)),
            source,
        },
    }
}

#[cfg(target_os = "linux")]
pub(super) fn claim_scope(
    scope: &mut Option<super::super::resource_scope::Gate>,
) -> Result<&mut super::super::resource_scope::Gate, ProcessError> {
    let gate = scope
        .as_mut()
        .ok_or_else(|| containment_other("resource scope is required"))?;
    gate.claim().map_err(ProcessError::Containment)?;
    Ok(gate)
}

/// Process failure that cannot be represented by a successful receipt
#[derive(Debug)]
pub(in crate::workbench::tshark) enum ProcessError {
    Spawn(io::Error),
    Containment(io::Error),
    MemoryLimit(Box<l2_workbench::tshark::ScopeReceipt>),
    TaskLimit(Box<l2_workbench::tshark::ScopeReceipt>),
    ScopeCleanup {
        primary: Option<Box<Self>>,
        source: io::Error,
    },
    WorkerSpawn {
        worker: &'static str,
        source: io::Error,
    },
    Read(io::Error),
    Cancelled,
    TimedOut,
    OutputLimit,
    ObjectExportLimit(ObjectExportLimit),
    ObjectExportTimeout(ObjectExportTimeout),
    ObjectExportResourceLimit(ObjectExportResourceLimit),
}

impl fmt::Display for ProcessError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spawn(error) => write!(formatter, "could not start TShark: {error}"),
            Self::Containment(error) => write!(formatter, "could not contain TShark: {error}"),
            Self::MemoryLimit(receipt) => write!(
                formatter,
                "TShark encountered an out-of-memory event (effective limit: {} bytes)",
                receipt.effective_memory_max_bytes
            ),
            Self::TaskLimit(receipt) => write!(
                formatter,
                "TShark reached its task limit (effective limit: {})",
                receipt.effective_tasks_max
            ),
            Self::ScopeCleanup {
                primary: Some(primary),
                source,
            } => {
                write!(
                    formatter,
                    "{primary}; resource scope cleanup failed: {source}"
                )
            }
            Self::ScopeCleanup {
                primary: None,
                source,
            } => {
                write!(formatter, "resource scope cleanup failed: {source}")
            }
            Self::WorkerSpawn { worker, source } => {
                write!(
                    formatter,
                    "could not start TShark {worker} reader: {source}"
                )
            }
            Self::Read(error) => write!(formatter, "could not capture TShark output: {error}"),
            Self::Cancelled => formatter.write_str("TShark object export was cancelled"),
            Self::TimedOut => formatter.write_str("TShark exceeded its time budget"),
            Self::OutputLimit => formatter.write_str("TShark output exceeded its byte budget"),
            Self::ObjectExportLimit(limit) => formatter.write_str(&limit.describe()),
            Self::ObjectExportTimeout(timeout) => formatter.write_str(&timeout.describe()),
            Self::ObjectExportResourceLimit(limit) => formatter.write_str(&limit.describe()),
        }
    }
}

impl Error for ProcessError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Spawn(error)
            | Self::Containment(error)
            | Self::Read(error)
            | Self::WorkerSpawn { source: error, .. } => Some(error),
            Self::ScopeCleanup {
                primary: Some(primary),
                ..
            } => Some(primary.as_ref()),
            Self::ScopeCleanup { source, .. } => Some(source),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::workbench::tshark) enum ResourceLimit {
    Memory,
    Tasks,
}

pub(in crate::workbench::tshark) fn resource_limit(
    receipt: &l2_workbench::tshark::ScopeReceipt,
) -> Option<ResourceLimit> {
    let usage = receipt.usage?;
    if usage
        .memory_events
        .is_some_and(|events| events.oom > 0 || events.oom_kill > 0)
    {
        Some(ResourceLimit::Memory)
    } else if usage.tasks_max_events.is_some_and(|events| events > 0) {
        Some(ResourceLimit::Tasks)
    } else {
        None
    }
}
