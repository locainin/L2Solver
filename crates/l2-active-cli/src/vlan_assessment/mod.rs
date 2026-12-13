//! Bounded two-interface ARP canary assessment

#[cfg(target_os = "linux")]
mod budget;
#[cfg(target_os = "linux")]
mod decision;
#[cfg(target_os = "linux")]
mod engine;
#[cfg(target_os = "linux")]
mod output;
#[cfg(target_os = "linux")]
mod prepare;
mod run;
#[cfg(target_os = "linux")]
mod scope;

pub use self::run::run;
