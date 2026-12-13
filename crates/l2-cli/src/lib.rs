//! Command-line models that are safe to exercise without starting the process

#![forbid(unsafe_code)]

pub mod arguments;
pub mod byte_compare;
#[cfg(feature = "workbench")]
pub mod job_ui;
