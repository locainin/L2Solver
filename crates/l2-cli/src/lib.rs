//! Command-line models that are safe to exercise without starting the process

#![forbid(unsafe_code)]

pub mod arguments;
pub mod byte_compare;
#[cfg(feature = "workbench")]
pub mod job_ui;

// The argument parser and runtime monitor share one Linux memory reader
#[cfg(all(feature = "workbench", target_os = "linux"))]
#[doc(hidden)]
#[path = "recovery_job/system_memory.rs"]
pub mod system_memory;
