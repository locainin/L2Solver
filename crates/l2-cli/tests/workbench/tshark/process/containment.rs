use super::super::{
    DiagnosticState, OutputControl, ProcessError, ProcessGate, ResourceLimit, ScopeSession,
    StreamingMonitor, ThreadSpawner, WorkerSpawner, read_bootstrap_line, resource_limit,
    run_streaming_inner, run_with_gate_and_spawner, spawn_with_output, wait_for_streaming,
};
use super::{ObjectExportBudget, capture_policy, env_path, policy, sh_args, temp_objects};
use l2_workbench::{
    job::{CgroupMemoryEvents, Job},
    tshark::{ScopeReceipt, ScopeUsage},
};
use std::{
    error::Error,
    ffi::OsString,
    fs, io,
    path::Path,
    process::Stdio,
    sync::{Arc, Mutex},
    thread::JoinHandle,
    time::{Duration, Instant},
};

use support::{
    FailingSpawner, FreezeState, GateFault, TestGate, VerifyMode, assert_proc_gone, run_gated,
    run_streaming_gated, scope_receipt, scope_usage,
};

#[path = "containment/completion_and_events.rs"]
mod completion_and_events;
#[path = "containment/gate_and_cleanup.rs"]
mod gate_and_cleanup;
#[path = "containment/support.rs"]
mod support;
