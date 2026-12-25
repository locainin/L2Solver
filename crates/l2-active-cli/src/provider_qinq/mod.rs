//! Execute a finite authenticated provider-QinQ matrix across two dedicated interfaces

mod entry;
#[cfg(target_os = "linux")]
mod execution;
#[cfg(target_os = "linux")]
mod output;

pub use entry::run;
