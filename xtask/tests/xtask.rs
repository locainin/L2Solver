#[path = "xtask/args.rs"]
mod args;
#[path = "xtask/dependency_policy.rs"]
mod dependency_policy;
#[cfg(unix)]
#[path = "xtask/fuzz_command.rs"]
mod fuzz_command;
#[cfg(target_os = "linux")]
#[path = "xtask/install.rs"]
mod install;
#[cfg(target_os = "linux")]
#[path = "xtask/offline.rs"]
mod offline;
#[path = "xtask/package.rs"]
mod package;
#[path = "xtask/process.rs"]
mod process;
#[path = "xtask/structure.rs"]
mod structure;
